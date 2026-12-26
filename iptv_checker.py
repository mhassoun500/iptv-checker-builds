#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mo IPTV Checker - فاحص سيرفرات IPTV
-----------------------------------
التشغيل:            python iptv_checker.py        (تفتح الواجهة في المتصفح تلقائياً)
وضع سطر الأوامر:    python iptv_checker.py servers.txt
المتطلبات: Python 3.8 أو أحدث فقط - لا يحتاج أي مكتبات إضافية.
"""
import os
import json
import re
import ssl
import sys
import time
import socket
import base64
import atexit
import queue
import random
import select
import secrets
import difflib
import hashlib
import hmac
import http.client
import shutil
import subprocess
import tempfile
import threading
import unicodedata
import webbrowser
from collections import deque
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

VERSION = "8.6"
UA = "VLC/3.0.20 LibVLC/3.0.20"
DEFAULT_TIMEOUT = 15

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE
_PROXY = {'url': ''}


def _data_dir():
    """مجلد بيانات قابل للكتابة دائماً (إعدادات، جلسة، سجل، مكتبات المشغّل)."""
    env = os.environ.get('MOIPTV_DATA')
    try:
        if env:
            d = env
        elif sys.platform.startswith('win'):
            d = os.path.join(os.environ.get('APPDATA') or os.path.expanduser('~'), 'Mo IPTV Checker')
        elif sys.platform == 'darwin':
            d = os.path.join(os.path.expanduser('~'), 'Library', 'Application Support', 'Mo IPTV Checker')
        else:
            d = os.path.join(os.environ.get('XDG_CONFIG_HOME') or os.path.join(os.path.expanduser('~'), '.config'),
                             'mo-iptv-checker')
        os.makedirs(d, exist_ok=True)
        t = os.path.join(d, '.w')
        with open(t, 'w') as f:
            f.write('1')
        os.remove(t)
        return d
    except Exception:
        d = os.path.join(tempfile.gettempdir(), 'mo-iptv-checker')
        os.makedirs(d, exist_ok=True)
        return d


_DATA_DIR = _data_dir()
_CFG_PATH = os.path.join(_DATA_DIR, 'iptv_checker_config.json')
_SESSION_PATH = os.path.join(_DATA_DIR, 'session.json')
_HIST_PATH = os.path.join(_DATA_DIR, 'history.json')
_LIB_DIR = os.path.join(_DATA_DIR, 'lib')
try:                                                   # ترحيل ملف الإعدادات القديم (كان بجانب الملف التنفيذي)
    _old_base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
    _old_cfg = os.path.join(_old_base, 'iptv_checker_config.json')
    if os.path.exists(_old_cfg) and not os.path.exists(_CFG_PATH) and os.path.abspath(_old_cfg) != os.path.abspath(_CFG_PATH):
        shutil.copyfile(_old_cfg, _CFG_PATH)
except Exception:
    pass
TOKEN = secrets.token_urlsafe(18)                      # رمز جلسة عشوائي يحمي الوسيط المحلي


# ---- بروكسي SOCKS4/5 (الأسماء تُحل عند البروكسي، فلا يتسرب اسم السيرفر) ----
def _recv_n(sock, n):
    b = b''
    while len(b) < n:
        c = sock.recv(n - len(b))
        if not c:
            raise OSError('أغلق البروكسي الاتصال')
        b += c
    return b


def socks_connect(proxy_url, host, port, timeout=None):
    p = urllib.parse.urlsplit(proxy_url)
    user, pw = urllib.parse.unquote(p.username or '').encode(), urllib.parse.unquote(p.password or '').encode()
    t = timeout if isinstance(timeout, (int, float)) else 30
    sock = socket.create_connection((p.hostname, p.port or 1080), t)
    try:
        try:
            name = host.encode('idna') if not host.isascii() else host.encode()
        except UnicodeError:
            name = host.encode('utf-8')
        if p.scheme.lower().startswith('socks4'):
            sock.sendall(b'\x04\x01' + int(port).to_bytes(2, 'big') + b'\x00\x00\x00\x01' + user + b'\x00' + name + b'\x00')
            r = _recv_n(sock, 8)
            if r[1] != 90:
                raise OSError('رفض بروكسي SOCKS الاتصال')
            return sock
        sock.sendall(b'\x05\x02\x00\x02' if user else b'\x05\x01\x00')
        r = _recv_n(sock, 2)
        if r[0] != 5 or r[1] == 255:
            raise OSError('بروكسي SOCKS يطلب مستخدماً وكلمة مرور' if r[0] == 5 else 'ليس بروكسي SOCKS5')
        if r[1] == 2:
            sock.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
            if _recv_n(sock, 2)[1] != 0:
                raise OSError('بيانات بروكسي SOCKS خاطئة')
        try:
            addr = b'\x01' + socket.inet_aton(host) if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', host) else None
        except OSError:
            addr = None
        if addr is None and ':' in host:
            addr = b'\x04' + socket.inet_pton(socket.AF_INET6, host.strip('[]'))
        sock.sendall(b'\x05\x01\x00' + (addr or b'\x03' + bytes([len(name)]) + name) + int(port).to_bytes(2, 'big'))
        r = _recv_n(sock, 4)
        if r[1] != 0:
            raise OSError({2: 'البروكسي يمنع هذا الاتصال', 3: 'الشبكة غير متاحة عبر البروكسي', 4: 'السيرفر غير متاح عبر البروكسي',
                           5: 'السيرفر رفض الاتصال عبر البروكسي'}.get(r[1], 'فشل اتصال بروكسي SOCKS'))
        _recv_n(sock, {1: 4, 4: 16}.get(r[3]) or _recv_n(sock, 1)[0])
        _recv_n(sock, 2)
        return sock
    except BaseException:
        sock.close()
        raise


class _SocksHTTP(urllib.request.HTTPHandler):
    def __init__(self, proxy):
        super().__init__()
        self.px = proxy

    def http_open(self, req):
        px = self.px

        class C(http.client.HTTPConnection):
            def connect(self):
                self.sock = socks_connect(px, self.host, self.port, self.timeout)
        return self.do_open(C, req)


class _SocksHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, proxy, ctx):
        super().__init__(context=ctx)
        self.px, self.mo_ctx = proxy, ctx

    def https_open(self, req):
        px, ctx = self.px, self.mo_ctx

        class C(http.client.HTTPSConnection):
            def connect(self):
                self.sock = ctx.wrap_socket(socks_connect(px, self.host, self.port, self.timeout), server_hostname=self.host)
        return self.do_open(C, req, context=ctx)


def _build_opener(proxy_url=''):
    handlers = [urllib.request.HTTPSHandler(context=_SSL)]
    proxy_url = (proxy_url or '').strip()
    if proxy_url:
        scheme = proxy_url.lower().split('://', 1)[0]
        if scheme in ('socks4', 'socks5', 'socks5h', 'socks4a'):
            handlers = [_SocksHTTP(proxy_url), _SocksHTTPS(proxy_url, _SSL), urllib.request.ProxyHandler({})]
        elif scheme.startswith('socks'):
            raise RuntimeError('نوع البروكسي غير معروف — استخدم socks5://host:port أو http://host:port')
        else:
            if '://' not in proxy_url:
                proxy_url = 'http://' + proxy_url
            handlers.append(urllib.request.ProxyHandler({'http': proxy_url, 'https': proxy_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))   # تجاهل بروكسي النظام
    return urllib.request.build_opener(*handlers)


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith('https://'):
            raise urllib.error.URLError('تحويل إلى رابط غير آمن')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _secure_ctx():
    """سياق يتحقق من شهادة الموقع — للتحديث وتنزيل المكتبات فقط.
    (سيرفرات IPTV تستخدم شهادات ذاتية غالباً، لذلك تبقى على السياق المتساهل _SSL)."""
    ctx = ssl.create_default_context()
    try:                                                # النسخ المبنية لا تجد شهادات النظام على ماك — certifi مضمّنة فيها
        import certifi
        ctx.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass
    if sys.platform == 'darwin' and os.path.exists('/etc/ssl/cert.pem'):
        try:
            ctx.load_verify_locations(cafile='/etc/ssl/cert.pem')
        except Exception:
            pass
    return ctx


def _secure_opener():
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=_secure_ctx()), _HttpsOnlyRedirect(),
                                       urllib.request.ProxyHandler({}))


def _need_https(url):
    if not str(url).lower().startswith('https://'):
        raise RuntimeError('رابط التحديث غير آمن')
    return url


def _is_cert_error(e):
    return isinstance(e, ssl.SSLCertVerificationError) or isinstance(getattr(e, 'reason', None), ssl.SSLCertVerificationError)


_CERT_MSG = 'تعذّر التحقق من هوية الموقع — أُوقفت العملية حمايةً لك. جرّب شبكة أخرى أو تأكد من تاريخ الجهاز.'


def apply_proxy(url):
    global _OPENER
    op = _build_opener(url)        # قد يرفع استثناء لصيغة غير مدعومة قبل التبديل
    _OPENER = op
    _PROXY['url'] = (url or '').strip()


def test_proxy():
    for u in ('https://api.ipify.org/?format=json', 'http://api.ipify.org/?format=json'):
        try:
            with _OPENER.open(urllib.request.Request(u, headers={'User-Agent': UA}), timeout=12) as r:
                return json.loads(r.read(4000).decode('utf-8', 'replace')).get('ip')
        except Exception:
            continue
    return None


_FILE_LOCK = threading.Lock()


def _write_json(path, obj):
    try:
        tmp = path + '.tmp'
        with _FILE_LOCK:
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(obj, f, ensure_ascii=False)
            os.replace(tmp, path)
        return True
    except Exception:
        return False


# ---- قفل البيانات برقم سري ----
# السيرفرات ونسخها الاحتياطية والسجل وقوائم القنوات تُحفظ مشفّرة في ملفات .lock.
# المفتاح يُشتق من الرقم السري (scrypt)، والتشفير بتيار SHAKE-256 مع مصادقة HMAC-SHA256، ولا يُحفظ الرقم في أي مكان.
_LOCK_PATH = os.path.join(_DATA_DIR, 'lock.json')
_LK = {'key': None}


class Locked(Exception):
    pass


def lock_info():
    try:
        with open(_LOCK_PATH, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def _derive(pin, info):
    salt, pin = base64.b64decode(info['salt']), unicodedata.normalize('NFKC', str(pin)).encode('utf-8')
    if info.get('kdf') == 'scrypt':
        return hashlib.scrypt(pin, salt=salt, n=1 << 15, r=8, p=1, maxmem=1 << 26, dklen=64)
    return hashlib.pbkdf2_hmac('sha256', pin, salt, 600_000, 64)


def _xor(data, key, nonce):
    ks = hashlib.shake_256(key[:32] + nonce).digest(len(data))
    return (int.from_bytes(data, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(len(data), 'big')


def seal(obj, key):
    nonce, raw = secrets.token_bytes(24), json.dumps(obj, ensure_ascii=False).encode('utf-8')
    ct = _xor(raw, key, nonce)
    return {'enc': 1, 'n': base64.b64encode(nonce).decode(), 'd': base64.b64encode(ct).decode(),
            'm': hmac.new(key[32:], nonce + ct, 'sha256').hexdigest()}


def unseal(o, key):
    nonce, ct = base64.b64decode(o['n']), base64.b64decode(o['d'])
    if not hmac.compare_digest(hmac.new(key[32:], nonce + ct, 'sha256').hexdigest(), str(o['m'])):
        raise ValueError('ملف مشفّر تالف أو الرقم خاطئ')
    return json.loads(_xor(ct, key, nonce).decode('utf-8'))


def is_locked():
    return _LK['key'] is None and os.path.exists(_LOCK_PATH)


def _write_secret(path, obj):
    if not os.path.exists(_LOCK_PATH):
        return _write_json(path, obj)
    if _LK['key'] is None:
        return False
    return _write_json(path + '.lock', seal(obj, _LK['key']))


def _read_secret(path):
    """يقرأ ملفاً محمياً (أو عادياً إن لم يكن القفل مفعّلاً). يرفع استثناء إن لم يوجد."""
    if not os.path.exists(_LOCK_PATH):
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    if _LK['key'] is None:
        raise Locked()
    with open(path + '.lock', encoding='utf-8') as f:
        return unseal(json.load(f), _LK['key'])


def _secret_files():
    out = [_SESSION_PATH, _HIST_PATH]
    for d in (_SESS_BAK_DIR, os.path.join(_DATA_DIR, 'cache')):
        try:
            out += [os.path.join(d, n) for n in os.listdir(d)]
        except OSError:
            pass
    return sorted({p[:-5] if p.endswith('.lock') else p for p in out if p.endswith(('.json', '.json.lock'))})


def lock_enable(pin):
    if os.path.exists(_LOCK_PATH):
        return {'ok': False, 'error': 'القفل مفعّل مسبقاً'}
    if len(str(pin)) < 4:
        return {'ok': False, 'error': 'الرقم السري قصير — 4 خانات على الأقل'}
    hist_flush()
    info = {'v': 1, 'kdf': 'scrypt' if hasattr(hashlib, 'scrypt') else 'pbkdf2', 'salt': base64.b64encode(secrets.token_bytes(16)).decode()}
    key = _derive(pin, info)
    info['check'] = seal('ok', key)
    todo, done = [p for p in _secret_files() if os.path.exists(p)], []
    for p in todo:                                          # المشفّر أولاً، ولا يُحذف الأصل إلا بعد نجاح الجميع
        try:
            with open(p, encoding='utf-8') as f:
                obj = json.load(f)
        except Exception:
            done.append(p)                                   # ملف تالف أصلاً
            continue
        if not _write_json(p + '.lock', seal(obj, key)):
            return {'ok': False, 'error': 'تعذّرت الكتابة على القرص — لم يتغير شيء'}
        done.append(p)
    if not _write_json(_LOCK_PATH, info):
        return {'ok': False, 'error': 'تعذّرت الكتابة على القرص — لم يتغير شيء'}
    _LK['key'] = key
    for p in done:
        try:
            os.remove(p)
        except OSError:
            pass
    return {'ok': True}


_LOCK_TRY = {'n': 0, 'until': 0.0}


def lock_open(pin):
    info, now = lock_info(), time.time()
    if not info:
        return {'ok': True}
    if now < _LOCK_TRY['until']:
        return {'ok': False, 'error': f"محاولات كثيرة — انتظر {int(_LOCK_TRY['until'] - now) + 1} ثانية"}
    key = _derive(pin, info)
    try:
        unseal(info['check'], key)
    except Exception:
        _LOCK_TRY['n'] += 1
        if _LOCK_TRY['n'] >= 5:
            _LOCK_TRY['until'] = now + min(300, 5 * 2 ** (_LOCK_TRY['n'] - 5))
        return {'ok': False, 'error': 'الرقم السري غير صحيح'}
    _LOCK_TRY.update(n=0, until=0.0)
    _LK['key'] = key
    return {'ok': True}


def lock_disable(pin):
    r = lock_open(pin)
    if not r['ok']:
        return r
    hist_flush()
    done = []
    for p in _secret_files():
        if not os.path.exists(p + '.lock'):
            continue
        try:
            obj = _read_secret(p)
        except Exception:
            continue
        if not _write_json(p, obj):
            return {'ok': False, 'error': 'تعذّرت الكتابة على القرص — ما زال القفل مفعّلاً'}
        done.append(p)
    os.remove(_LOCK_PATH)
    _LK['key'] = None
    for p in done:
        try:
            os.remove(p + '.lock')
        except OSError:
            pass
    return {'ok': True}


def lock_now():
    global _HIST
    hist_flush()
    with _HIST_LOCK:
        _HIST = None
    _LK['key'] = None
    _REG.clear()
    with _CH_LOCK:
        _CH_CACHE.clear()


def lock_reset():
    """نسي الرقم: ابدأ بقائمة فارغة. الملفات المشفّرة تُنقل إلى مجلد جانبي ولا تُحذف."""
    if not os.path.exists(_LOCK_PATH):
        return {'ok': False}
    d = os.path.join(_DATA_DIR, 'locked-' + time.strftime('%Y%m%d-%H%M%S'))
    os.makedirs(d, exist_ok=True)
    for p in _secret_files():
        if os.path.exists(p + '.lock'):
            os.replace(p + '.lock', os.path.join(d, os.path.basename(p) + '.lock'))
    os.replace(_LOCK_PATH, os.path.join(d, 'lock.json'))
    lock_now()
    return {'ok': True, 'dir': d}


def load_cfg():
    try:
        with open(_CFG_PATH, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(d):
    cur = load_cfg()
    cur.update(d)
    _write_json(_CFG_PATH, cur)


DEFAULT_SETTINGS = {'per_domain': 2, 'ffmpeg_path': '', 'ext_player': 'auto', 'ext_player_path': '',
                    'ext_direct': False, 'updates': True, 'auto_hours': 0, 'deep_default': False,
                    'count_default': False, 'timeout': 15, 'conc': 8, 'adult_scan': True, 'ua_auto': True, 'window_engine': 'auto', 'noport': True,
                    'test_channels': '', 'notify': True, 'notify_days': 3, 'gpu': True, 'auto_switch': True}


def get_settings():
    s = dict(DEFAULT_SETTINGS)
    try:
        s.update(load_cfg().get('settings') or {})
    except Exception:
        pass
    return s


def set_settings(d):
    cur = get_settings()
    for k, v in (d or {}).items():
        if k in DEFAULT_SETTINGS:
            cur[k] = v
    save_cfg({'settings': cur})
    return cur


# ---- سجل التشخيص (بدون كلمات مرور) ----
_LOG = deque(maxlen=500)


def _redact(t):
    t = re.sub(r'(password|pass|pwd)=[^&\s]+', r'\1=***', str(t), flags=re.I)
    return re.sub(r'/(live|movie|series)/([^/\s]+)/([^/\s]+)/', r'/\1/\2/***/', t)


def log_event(kind, msg):
    _LOG.append({'t': time.strftime('%H:%M:%S'), 'k': kind, 'm': _redact(msg)[:300]})


# ---- إشعارات النظام ----
def notify_cmd(title, body, plat=None):
    """أمر إظهار إشعار النظام (النص يمر كوسيط أو متغير بيئة، ولا يُدمج داخل الأمر)."""
    plat = plat or sys.platform
    title, body = str(title)[:120], str(body)[:400]
    if plat == 'darwin':
        return ['osascript', '-e', 'on run argv', '-e', 'display notification (item 2 of argv) with title (item 1 of argv) sound name "Glass"',
                '-e', 'end run', title, body], {}
    if plat.startswith('win'):
        ps = ("$ErrorActionPreference='Stop';"
              "[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];"
              "$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
              "$t=$x.GetElementsByTagName('text');"
              "[void]$t.Item(0).AppendChild($x.CreateTextNode($env:MO_T));[void]$t.Item(1).AppendChild($x.CreateTextNode($env:MO_B));"
              "$id='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
              "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))")
        return ['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps], {'MO_T': title, 'MO_B': body}
    return ['notify-send', '--', title, body], {}


def notify(title, body):
    try:
        cmd, env = notify_cmd(title, body)
        kw = {'creationflags': 0x08000000} if os.name == 'nt' else {}
        p = subprocess.run(cmd, env=dict(os.environ, **env), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, timeout=20, **kw)
        if p.returncode:
            log_event('notify', 'تعذّر إظهار الإشعار: ' + p.stderr.decode('utf-8', 'replace')[:200])
        return p.returncode == 0
    except Exception as e:
        log_event('notify', f'تعذّر إظهار الإشعار: {e}')
        return False


# ---- سجل تاريخي لنتائج الفحص ----
_HIST = None
_HIST_DIRTY = False
_HIST_LOCK = threading.Lock()


def _hist_load():
    global _HIST
    if _HIST is None:
        try:
            _HIST = _read_secret(_HIST_PATH)
        except Exception:
            if is_locked():
                return {}
            _HIST = {}
    return _HIST


def hist_record(key, out):
    global _HIST_DIRTY
    e = {'t': int(time.time()), 's': out.get('state'), 'e': out.get('exp_ts'), 'ms': out.get('ping_ms')}
    with _HIST_LOCK:
        h = _hist_load()
        lst = h.setdefault(key, [])
        prev = lst[-1] if lst else None
        lst.append(e)
        del lst[:-60]
        while len(h) > 4000:
            h.pop(next(iter(h)))
        _HIST_DIRTY = True
        return prev, list(lst[-10:])


def _hist_all(key):
    with _HIST_LOCK:
        return list(_hist_load().get(key) or [])


def stability(lst):
    """نسبة الثبات: كم مرة وجدنا السيرفر يعمل من آخر الفحوص. الفحوص المتلاحقة (أقل من 3 دقائق) تُحسب فحصاً واحداً،
    والمنتهي أو الخاطئ لا يدخل في الحساب لأنه ليس عطلاً."""
    runs = []
    for e in lst:
        ok = {'active': 1, 'active_m3u': 1, 'offline': 0, 'error': 0}.get(e.get('s'))
        if ok is None:
            continue
        if runs and e.get('t', 0) - runs[-1][0] < 180:
            runs[-1] = (runs[-1][0], ok)
        else:
            runs.append((e.get('t', 0), ok))
    n = len(runs)
    return {'n': n, 'ok': sum(x[1] for x in runs), 'since': runs[0][0]} if n else None


def hist_flush():
    global _HIST_DIRTY
    with _HIST_LOCK:
        if _HIST is not None and _HIST_DIRTY:
            _HIST_DIRTY = False
            _write_secret(_HIST_PATH, _HIST)


def _hist_saver():
    while True:
        time.sleep(5)
        try:
            hist_flush()
        except Exception:
            pass


atexit.register(lambda: hist_flush())


_OPENER = _build_opener('')

# ----------------------------------------------------------------------------
#  استخراج البيانات من النص الملصوق
# ----------------------------------------------------------------------------
URL_RE = re.compile(r'https?://[^\s"\'<>`]+', re.I)
BARE_HOST_RE = re.compile(
    r'^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{2,5})?/?$|^\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?/?$', re.I)
SEP = r'\s*[^\w\s]+\s*'          # أي فاصل:  :  =  ➤  ->  👉  |
VAL = r'([^\s|,;]+)'
LBL_HOST = r'(?:host|server|url|portal|panel|dns|domain|serveur|servidor|h[oô]te|sunucu|السيرفر|سيرفر|الخادم|خادم|الرابط|رابط|الهوست|هوست)'
LBL_USER = r'(?:us[e3](?:r?\s*[nm]{1,2}[a@4]?(?:m|rn)[e3]|rn|r)|login|log\s*in|(?:nom\s*d.?\s*)?utilisateur|identifiant|usuario|benutzer(?:name)?|kullan[iı]c[iı](?:\s*ad[iı])?|اسم\s*المستخدم|المستخدم|يوزر\s*نيم|اليوزر|يوزر)'
LBL_PASS = r'(?:p[a@4][s5]{2}(?:\s*w[o0][rn]?[dn])?|pwd|mot\s*de\s*passe|mdp|contrase[nñ]a|clave|passwort|kennwort|[sş]ifre|كلمة\s*(?:المرور|السر)|الباسورد|باسورد|الرقم\s*السري|الباس|باس)'
RE_HOST = re.compile(r'(?<!\w)' + LBL_HOST + SEP + VAL, re.I)
RE_USER = re.compile(r'(?<!\w)' + LBL_USER + SEP + VAL, re.I)
RE_PASS = re.compile(r'(?<!\w)' + LBL_PASS + SEP + VAL, re.I)
STREAM_ID = re.compile(r'^\d+(?:\.[a-z0-9]{2,4})?$', re.I)
PATH_KINDS = ('live', 'movie', 'series', 'timeshift', 'hls')
# تسميات بحرف واحد في أول السطر:  U: user   P: pass
RE_U1 = re.compile(r'^\W*u\s*[:=➤»>]+\s*([^\s|,;]+)\s*$', re.I)
RE_P1 = re.compile(r'^\W*p\s*[:=➤»>]+\s*([^\s|,;]+)\s*$', re.I)
# رابط بلا بروتوكول:  a.com:8080/get.php?username=...
NOSCHEME_RE = re.compile(r'(?<![\w/.@:%-])((?:(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?'
                         r'/(?:get|player_api|panel_api|xmltv)\.php\?)', re.I)
RE_COMBO = re.compile(r'^([^\s:/|,;"\'<>]{3,}):([^\s:/|,;"\'<>]{3,})$')
# كلمات تأتي قبل النقطتين في الرسائل وليست أسماء مستخدمين
_NOT_USER = re.compile(r'^\W*(?:status|state|active|exp(?:iry|ires?|ired?|iration|_?date)?|end(?:s|date|_date)?|valid(?:ity|until)?|date|days?|'
                       r'max(?:_?con\w*|imum)?|con(?:s|n|ns|nections?)?|creat(?:ed|ion)(?:_?at)?|trial|time(?:zone|shift)?|zone|country|'
                       r'port|type|real|name|info|notes?|user(?:s|name)?|pass(?:word|es)?|pwd|host|server|url|dns|m3u8?|epg|portal|panel|mac|'
                       r'channels?|live|vods?|movies?|series|by|from|hits?|telegram|instagram|whatsapp|join|https?|version|output|format|'
                       r'categor(?:y|ies)|scan(?:ner|ned)?|sn|serial|device|signature|adults?|parent|message|city|isp|ip|proxy|bouquets?)$', re.I)
_NOT_PASS = re.compile(r'^(?:active|unlimited|yes|no|true|false|null|none|n/a|\d{1,2}|\d{4}-\d\d-\d\d|\d{1,2}[./-]\d{1,2}[./-]\d{2,4})$', re.I)


def _tok(v):
    return v.strip().strip('\'"`*').strip()


def _host_of(p):
    h = p.hostname
    if not h:
        return None
    if ':' in h:                                  # عنوان IPv6
        h = '[' + h + ']'
    try:
        port = p.port
    except ValueError:
        port = None
    scheme = (p.scheme or 'http').lower()
    return f"{scheme}://{h}" + (f":{port}" if port else "")


def _query(q):
    out = {}
    for kv in q.split('&'):
        k, _, v = kv.partition('=')
        if k:
            out[k.strip().lower()] = urllib.parse.unquote(v)
    return out


def parse_url(u):
    """يرجع (host, user, pass) - قد يكون user/pass فارغين إذا الرابط بدون بيانات دخول. الرابط المكسور يرجع فارغاً."""
    try:
        return _parse_url(u)
    except ValueError:
        return None, None, None


def _parse_url(u):
    u = u.strip().rstrip('.,;)]}>\'"*')
    parts = u.split('|')
    if len(parts) < 3 and re.search(r'[,;]', u) and not re.search(r'(?:username|user)=', u, re.I):   # host,user,pass
        alt = re.split(r'[,;]', u)
        if len(alt) >= 3 and alt[1].strip() and alt[2].strip() and not urllib.parse.urlsplit(alt[0]).path.strip('/'):
            parts = alt
    if len(parts) >= 3 and parts[1].strip() and parts[2].strip():      # host|user|pass
        h = _host_of(urllib.parse.urlsplit(parts[0]))
        return (h, _tok(parts[1]), _tok(parts[2])) if h else (None, None, None)
    p = urllib.parse.urlsplit(parts[0])
    h = _host_of(p)
    if not h:
        return None, None, None
    q = _query(p.query)
    user = q.get('username') or q.get('user')
    pw = q.get('password') or q.get('pass') or q.get('pwd')
    if user and pw:
        return h, user, pw
    if p.username and p.password:
        return h, urllib.parse.unquote(p.username), urllib.parse.unquote(p.password)
    segs = [urllib.parse.unquote(s) for s in p.path.split('/') if s]
    if len(segs) >= 3 and segs[0].lower() in PATH_KINDS:            # /live/user/pass/123.ts
        return h, segs[1], segs[2]
    if len(segs) == 3 and STREAM_ID.match(segs[2]):                   # /user/pass/123
        return h, segs[0], segs[1]
    return h, None, None


def _extract_json(text):
    """نص JSON: يجمع الكائنات التي فيها عنوان ومستخدم وكلمة مرور (أو بوابة وعنوان MAC). يرجع None إن لم يكن JSON."""
    t = (text or '').strip()
    if not t or t[0] not in '{[':
        return None
    try:
        root = json.loads(t)
    except ValueError:
        return None
    out = []

    def pick(o, names):
        for k, v in o.items():
            if re.sub(r'[^a-z0-9]', '', str(k).lower()) in names and isinstance(v, (str, int)) and str(v).strip():
                return str(v).strip()
        return ''

    def walk(o, depth=0):
        if depth > 12:
            return
        if isinstance(o, list):
            for x in o:
                walk(x, depth + 1)
        elif isinstance(o, dict):
            h = pick(o, ('server', 'serverurl', 'host', 'hostname', 'url', 'dns', 'portal', 'portalurl', 'domain', 'baseurl'))
            u = pick(o, ('username', 'user', 'login'))
            pw = pick(o, ('password', 'pass', 'pwd'))
            mac = pick(o, ('mac', 'macaddress'))
            port = pick(o, ('port',))
            if h and (u and pw or mac):
                if not re.match(r'https?://', h, re.I):
                    h = 'http://' + h
                try:
                    p = urllib.parse.urlsplit(h)
                    base = _host_of(p)
                    if base and port.isdigit() and not p.port:
                        base += ':' + port
                except ValueError:
                    base = None
                if base and u and pw:
                    out.append(('x', base, u, pw))
                elif base:
                    out.append(('s', h, mac, ''))
            for v in o.values():
                walk(v, depth + 1)
    walk(root)
    return out


def _qval(m, line):
    """قيمة التسمية؛ إن كانت بين علامتي اقتباس فخذ ما بينهما فقط."""
    i = m.start(1)
    q = line[i - 1:i]
    v = m.group(1)
    if q in ('"', "'") and q in v:
        v = v[:v.index(q)]
    return _tok(v)


def extract(text):
    """قراءة تكيّفية: تجمع host و user و pass بأي ترتيب، وبمجرد اكتمال الثلاثة
    تُغلق السجل وتبدأ سجلاً جديداً. تدعم: الهوست في آخر كل كتلة، أو مكتوباً مرة
    واحدة لعدة مستخدمين، أو الروابط الكاملة، مع تجاهل الرموز والتكرار.
    """
    out, seen = [], set()
    st = {'host': None, 'user': None, 'pass': None, 'fresh': False, 'last': None}
    mac_re = re.compile(r'(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}')
    pending_portal = {'u': None}
    pending_mac = {'m': None}

    def add_stalker(portal, mac):
        portal = portal.strip().rstrip('.,;')
        if not portal.lower().startswith('http'):
            portal = 'http://' + portal
        try:
            p = urllib.parse.urlsplit(portal)
        except ValueError:
            return
        if not p.path or p.path == '/':
            portal = portal.rstrip('/') + '/portal.php'   # مسار البوابة الافتراضي
        mac = mac.strip().upper().replace('-', ':')
        k = ('stalker', portal.lower(), mac)
        if k not in seen:
            seen.add(k)
            out.append({'type': 'stalker', 'portal': portal, 'mac': mac, 'host': portal, 'username': mac, 'password': ''})

    def add_m3u(url):
        url = url.strip().rstrip('.,;')
        k = ('m3u', url.lower())
        if k not in seen:
            seen.add(k)
            out.append({'type': 'm3u', 'm3uurl': url, 'host': url, 'username': '', 'password': ''})

    def add(h, u, pw):
        if h and u and pw:
            k = (h.lower(), u, pw)
            if k not in seen:
                seen.add(k)
                out.append({'host': h, 'username': u, 'password': pw})

    def flush(h):
        add(h, st['user'], st['pass'])
        st['last'] = h
        st['user'] = None
        st['pass'] = None
        st['fresh'] = False

    def p_user(v):
        if st['user'] is not None:                 # مستخدم جديد قبل اكتمال السابق
            h = st['host'] or st['last']
            if h and st['pass']:
                flush(h)
            else:
                st['user'] = None
                st['pass'] = None
        st['user'] = v

    def p_pass(v):
        st['pass'] = v
        if st['fresh'] and st['host'] and st['user']:   # الهوست جاهز من قبل → اكتمل
            flush(st['host'])

    def p_host(v):
        st['host'] = v
        st['fresh'] = True
        if st['user'] and st['pass']:                   # الهوست أتى أخيراً → اكتمل
            flush(st['host'])

    for kind, h0, a0, b0 in (_extract_json(text) or []):
        if kind == 'x':
            add(h0, a0, b0)
        elif mac_re.fullmatch(a0):
            add_stalker(h0, a0)
    if out:
        return out

    text = re.sub(r'&(amp|quot|lt|gt|nbsp|#0?39|#x27);',                 # نص منسوخ من كود صفحة ويب
                  lambda m: {'amp': '&', 'quot': '"', 'lt': '<', 'gt': '>', 'nbsp': ' '}.get(m.group(1).lower(), "'"),
                  text or '', flags=re.I)
    text = NOSCHEME_RE.sub(r'http://\1', text)
    clines = [(raw.replace('‏', '').replace('‎', '')
               .replace('﻿', '').replace('‍', '').strip())
              for raw in (text or '').splitlines()]

    def _mac_block_has_pass(i):
        # قاعدة: طالما يوجد باسورد في نفس الكتلة ⇒ السيرفر Xtream وليس Stalker
        # (Stalker لا يستخدم باسورد، بل MAC فقط). نبحث عن الباسورد قبل أو بعد سطر الـ MAC.
        if st['pass']:                                # باسورد مُلتقط قبل الـ MAC
            return True
        m0 = RE_PASS.search(clines[i])                # باسورد في نفس سطر الـ MAC
        if m0:
            return bool(_tok(m0.group(1)))
        for j in range(i + 1, len(clines)):           # ابحث للأمام حتى حدّ الكتلة
            lj = clines[j]
            if not lj:
                continue
            mp = RE_PASS.search(lj)
            if mp:
                return bool(_tok(mp.group(1)))
            if URL_RE.search(lj) or RE_USER.search(lj) or mac_re.search(lj):
                return False                          # بدأت كتلة/سيرفر جديد بلا باسورد
        return False

    def _single(j):
        """سطر من كلمة واحدة بلا تسمية ولا عنوان — مرشح لأن يكون مستخدماً أو كلمة مرور."""
        if j >= len(clines):
            return ''
        t = _tok(clines[j])
        if len(t) < 3 or re.search(r'[\s|<>]', t) or not re.search(r'[A-Za-z0-9]', t) or t.startswith('#'):
            return ''
        if URL_RE.search(t) or BARE_HOST_RE.match(t) or mac_re.search(t) or RE_COMBO.match(t):
            return ''
        if RE_HOST.search(t) or RE_USER.search(t) or RE_PASS.search(t) or RE_U1.match(t) or RE_P1.match(t):
            return ''
        return t

    combo_ok = False                                  # السطر السابق هوست وحده أو مستخدم:مرور
    skip = 0
    for i, line in enumerate(clines):
        if skip:
            skip -= 1
            continue
        if not line or line.startswith('#EXTINF'):
            continue
        prev_combo, combo_ok = combo_ok, False
        if re.search(r'user[\s_-]*agent', line, re.I):
            continue

        # --- Stalker: رابط بوابة + عنوان MAC (بأي شكل: سطر واحد أو سطرين، مع /portal.php أو بدونه) ---
        macs = mac_re.findall(line)
        line_urls = URL_RE.findall(line)
        if line_urls:
            pending_portal['u'] = line_urls[0]        # تذكّر آخر رابط كبوابة محتملة لأي MAC لاحق
        if macs and not _mac_block_has_pass(i):        # MAC بلا باسورد ⇒ Stalker؛ مع باسورد ⇒ يُكمَل كـ Xtream
            portal = None
            for u in line_urls:                       # فضّل رابطاً يبدو كبوابة
                if re.search(r'portal\.php|/c/|/stalker|/server/load\.php', u, re.I):
                    portal = u
                    break
            portal = portal or (line_urls[0] if line_urls else None) or pending_portal['u'] or st['host']
            if portal:
                for mc in macs:                       # البوابة نفسها قد يتبعها أكثر من MAC
                    add_stalker(portal, mc)
                if st['host'] and st['host'] == (parse_url(portal)[0] or portal):   # كان الهوست محجوزاً للـ Xtream → حرّره
                    st['host'] = st['user'] = st['pass'] = None
                    st['fresh'] = False
                pending_portal['u'] = portal
            else:
                pending_mac['m'] = macs[0]            # MAC قبل الهوست → انتظر رابطاً لاحقاً
            continue                                   # سطر فيه MAC بلا باسورد لا يُعامل كـ Xtream
        if pending_mac['m'] and line_urls:            # وصل الهوست بعد MAC سابق
            add_stalker(line_urls[0], pending_mac['m'])
            pending_mac['m'] = None
            continue

        # --- M3U: رابط قائمة مباشر بلا بيانات دخول Xtream ---
        if line_urls and not macs:
            u0 = line_urls[0]
            is_m3u = re.search(r'\.m3u8?(?:$|[?&])', u0, re.I) or (re.search(r'type=m3u', u0, re.I) and not re.search(r'username=', u0, re.I))
            if is_m3u and len(line_urls) == 1 and not (RE_USER.search(line) or RE_PASS.search(line)):
                _h, _u, _p = parse_url(u0)
                if not (_u and _p):                   # ليس رابط Xtream كامل
                    add_m3u(u0)
                    continue

        has_url = False
        has_label = bool(RE_HOST.search(line) or RE_USER.search(line) or RE_PASS.search(line))
        rest = line
        bare_hosts = []
        for u in URL_RE.findall(line):
            has_url = True
            rest = rest.replace(u, ' ')
            h, us, pw = parse_url(u)
            if not h:
                continue
            if us and pw:
                add(h, us, pw)                 # رابط كامل = سجل مستقل فوراً
            else:
                bare_hosts.append(h)
        if has_url:                            # الكلمات داخل الرابط نفسه (مثل my-server.com أو -domain) ليست تسميات
            has_label = bool(RE_HOST.search(rest) or RE_USER.search(rest) or RE_PASS.search(rest))
        if not has_url:
            mh = RE_HOST.search(rest)
            if mh:
                v = _tok(mh.group(1))
                if BARE_HOST_RE.match(v):
                    bare_hosts.append('http://' + v.lower().rstrip('/'))
                    rest = rest.replace(mh.group(0), ' ')
        mu = RE_USER.search(rest) or RE_U1.match(rest)
        mp = RE_PASS.search(rest) or RE_P1.match(rest)
        if mu:
            p_user(_qval(mu, rest))
        if mp:
            v = _qval(mp, rest)
            tail = rest[mp.end(1):]
            if v and tail[:1] in (',', ';', '|') and tail[1:2].strip() and re.match(r'^\W*' + LBL_PASS, rest, re.I) \
                    and not re.search(r'[\s:=]', tail.strip()) and not re.match(r'^[,;|]+\d{1,4}[./-]\d', tail):
                v = _tok(v + tail.strip())            # كلمة مرور فيها فاصلة، والسطر كله لها
            p_pass(v)
        toks = [t for t in (_tok(x) for x in re.split(r'[\s|,;]+', rest)) if t]
        if not has_label and not (mu or mp) and not macs:
            if has_url and bare_hosts and len(toks) == 2 and all(':' not in t and len(t) >= 2 for t in toks):
                h0 = bare_hosts[0]                    # http://host user pass — سجل كامل في سطر واحد
                add(h0, toks[0], toks[1])
                st.update(host=h0, last=h0, user=None, fresh=False)
                st['pass'] = None
                continue
            elif not has_url and not bare_hosts and len(toks) == 3 and ':' in toks[0] and BARE_HOST_RE.match(toks[0]) \
                    and all(':' not in t and len(t) >= 2 for t in toks[1:]):
                bare_hosts.append('http://' + toks[0].lower().rstrip('/'))      # host:port user pass
                p_user(toks[1])
                p_pass(toks[2])
            elif len(toks) == 1 and not BARE_HOST_RE.match(toks[0]) and (bare_hosts or prev_combo):
                mc = RE_COMBO.match(toks[0])          # user:pass بعد العنوان أو في سطر مستقل
                if mc and not _NOT_USER.match(mc.group(1)) and not _NOT_PASS.match(mc.group(2)):
                    h0 = bare_hosts[0] if bare_hosts else (st['host'] or st['last'])
                    if h0:
                        add(h0, mc.group(1), mc.group(2))
                        st['last'] = h0
                        combo_ok = True
                        if bare_hosts:
                            st['host'], st['fresh'] = h0, True
                            continue
                        continue
        if not bare_hosts and not has_url and not (mu or mp):
            # سطر فيه عنوان بلا بروتوكول وبلا كلمة Host (مثل tr.babo01.com:8080) → اعتبره هوست
            tok = rest.strip().strip('\'"`*<>').strip()
            if BARE_HOST_RE.match(tok):
                bare_hosts.append('http://' + tok.lower().rstrip('/'))
        for h in bare_hosts:                   # الهوست يُعالَج أخيراً ليُكمل السجل
            p_host(h)
        only_host = len(bare_hosts) == 1 and not (mu or mp) and (not toks or (len(toks) == 1 and (
            BARE_HOST_RE.match(toks[0]) or RE_HOST.search(line) or not re.search(r'\w', toks[0])))) and not st['user']
        if only_host:
            combo_ok = True
            # ثلاثة أسطر بلا تسميات: عنوان ثم مستخدم ثم كلمة مرور
            rest_i = [j for j in range(i + 1, min(len(clines), i + 4)) if clines[j]][:2]
            if len(rest_i) == 2 and rest_i[1] == rest_i[0] + 1:
                u1, p1 = _single(rest_i[0]), _single(rest_i[1])
                nx = clines[rest_i[1] + 1] if rest_i[1] + 1 < len(clines) else ''
                bounded = not nx or bool(URL_RE.search(nx) or BARE_HOST_RE.match(nx) or RE_HOST.search(nx))
                if u1 and p1 and (bounded or re.search(r'\d', u1 + p1)):
                    add(bare_hosts[0], u1, p1)
                    st['last'], st['host'], st['fresh'] = bare_hosts[0], None, False
                    skip = rest_i[1] - i

    # إغلاق آخر سجل (حالة كتابة الهوست مرة واحدة لعدة مستخدمين)
    if st['user'] and st['pass']:
        h = st['host'] or st['last']
        if h:
            add(h, st['user'], st['pass'])
    return out


# ----------------------------------------------------------------------------
#  الفحص
# ----------------------------------------------------------------------------
_UAS = (UA, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36',
        'okhttp/3.12.1')


_TL = threading.local()


def _cur_ua():
    """ترويسة User-Agent المخصصة للسيرفر الجاري التعامل معه (إن حدّدها المستخدم)."""
    return getattr(_TL, 'ua', '') or ''


def _get(url, timeout, limit=8_000_000, opener=None, ua=None):
    op = opener or _OPENER
    req = urllib.request.Request(url, headers={'User-Agent': ua or _cur_ua() or UA, 'Accept': '*/*', 'Connection': 'close'})
    t0 = time.time()
    with op.open(req, timeout=timeout) as r:
        data = r.read(limit)
        return r.status, data, int((time.time() - t0) * 1000)


def _fmt_ts(ts, fmt='%Y-%m-%d %H:%M'):
    try:
        return datetime.fromtimestamp(ts).strftime(fmt)
    except (OverflowError, OSError, ValueError):
        return ''


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _http_reason(code):
    if code == 401:
        return 'السيرفر رفض الدخول (401)'
    if code in (403, 451, 884):
        return f'السيرفر رفض الاتصال ({code}) — غالباً محجوب جغرافياً أو محظور، جرّب VPN'
    if code == 404:
        return 'العنوان غير موجود (404) — تأكد من الرابط والمنفذ'
    if code in (502, 503, 504, 520, 521, 522):
        return f'السيرفر متوقف أو مشغول حالياً ({code})'
    return f'HTTP {code}'


def _net_reason(e):
    reason = getattr(e, 'reason', e)
    s = str(reason).lower()
    if isinstance(reason, socket.timeout) or 'timed out' in s or isinstance(e, (socket.timeout, TimeoutError)):
        return 'انتهت مهلة الاتصال'
    if isinstance(reason, socket.gaierror) or 'name or service' in s or 'getaddrinfo' in s or 'nodename' in s:
        return 'اسم السيرفر غير موجود (DNS)'
    if 'refused' in s:
        return 'الاتصال مرفوض'
    if 'reset' in s:
        return 'السيرفر قطع الاتصال'
    if 'ssl' in s or 'certificate' in s:
        return 'مشكلة شهادة SSL'
    return str(reason)[:120]


def _fill_from_api(r, j):
    ui = j.get('user_info') or {}
    si = j.get('server_info') or {}
    auth = str(ui.get('auth', '')).strip()
    status = str(ui.get('status') or '').strip()
    r['status'] = status
    r['server_tz'] = si.get('timezone') or ''
    fm = ui.get('allowed_output_formats')
    r['formats'] = [str(x) for x in fm] if isinstance(fm, list) else []
    r['https_port'] = si.get('https_port') or ''
    if auth == '0':
        r['state'] = 'invalid'
        r['message'] = 'اسم المستخدم أو كلمة المرور غير صحيحة'
        return
    now = time.time()
    exp = ui.get('exp_date')
    if exp in (None, '', 'null', 'None', '0', 0):
        r['unlimited'] = True
    else:
        ts = _int(exp)
        if ts:
            r['exp_ts'] = ts
            r['exp_date'] = _fmt_ts(ts)
            r['days_left'] = int((ts - now) // 86400)
    r['active_cons'] = _int(ui.get('active_cons'))
    r['max_cons'] = _int(ui.get('max_connections'))
    tr = ui.get('is_trial')
    r['trial'] = None if tr is None else str(tr).strip() == '1'
    c = _int(ui.get('created_at'))
    r['created'] = _fmt_ts(c, '%Y-%m-%d') if c else ''
    st = status.lower()
    expired = r['exp_ts'] is not None and r['exp_ts'] < now
    if st == 'expired' or expired:
        r['state'] = 'expired'
        r['message'] = 'الاشتراك منتهي'
    elif st == 'active' or not st:
        r['state'] = 'active'
        if r['active_cons'] is not None and r['max_cons'] and r['active_cons'] >= r['max_cons']:
            r['message'] = 'كل الاتصالات مستخدمة حالياً'
    else:
        r['state'] = 'blocked'
        r['message'] = f'حالة الحساب: {status}'


def _m3u_fallback(r, timeout, prev='', opener=None):
    try:
        _, data, ms = _get(r['m3u'], timeout, limit=4096, opener=opener)
        if r['ping_ms'] is None:
            r['ping_ms'] = ms
        if b'#EXTM3U' in data or b'#EXTINF' in data:
            r['state'] = 'active_m3u'
            r['message'] = 'السيرفر يعمل لكنه لا يُظهر تاريخ الانتهاء'
        else:
            r['state'] = 'invalid'
            r['message'] = prev or 'السيرفر لم يُرجع قائمة قنوات (غالباً بيانات خاطئة)'
    except urllib.error.HTTPError as e:
        r['state'] = 'invalid' if e.code in (401, 403, 404, 405, 512, 884) else 'error'
        r['message'] = (prev + ' / ' if prev else '') + _http_reason(e.code)
    except Exception as e:
        r['state'] = 'error'
        r['message'] = (prev + ' / ' if prev else '') + _net_reason(e)
    return r


def _alt_host(host):
    """يرجع العنوان بالبروتوكول الآخر (http↔https) عندما يكون المنفذ افتراضياً أو غير مذكور."""
    m = re.match(r'^(https?)://([^/:]+)(?::(\d+))?(.*)$', host, re.I)
    if not m:
        return None
    sch, hn, port, rest = m.groups()
    if port in (None, '', '80', '443'):
        return ('https' if sch.lower() == 'http' else 'http') + '://' + hn + (rest or '')
    return None


def _api_fetch(host, qs, timeout, op):
    """يجلب player_api: يجرّب User-Agent بديلاً عند الحظر (403) والبروتوكول الآخر عند فشل الشبكة.
    يرجع (data, ms, host_used) أو يرفع آخر استثناء."""
    last = None
    cands = [host]
    alt = _alt_host(host)
    ci = 0
    retried = False
    while ci < len(cands):
        h = cands[ci]
        ci += 1
        net_err = False
        for ua in (((_cur_ua(),) + _UAS) if _cur_ua() else _UAS):
            try:
                _, data, ms = _get(f"{h}/player_api.php?{qs}", timeout, opener=op, ua=ua)
                return data, ms, h
            except urllib.error.HTTPError as e:
                last = e
                if e.code in (403, 451, 884):          # قد يكون حظر User-Agent — جرّب التالي
                    continue
                raise
            except Exception as e:
                last = e
                net_err = True
                break
        timed_out = net_err and ('timed out' in str(last).lower() or isinstance(last, (socket.timeout, TimeoutError)))
        if timed_out and not retried:                   # إعادة محاولة واحدة تلقائية عند انتهاء المهلة
            retried = True
            ci -= 1
            continue
        if net_err and alt and alt not in cands:
            if (not timed_out) or not re.search(r':\d+', host.split('://', 1)[-1].split('/')[0]):
                cands.append(alt)
    raise last


def check(host, user, pw, timeout=DEFAULT_TIMEOUT, count_channels=False, proxy=''):
    host = host.rstrip('/')
    op = _opener_for(proxy)
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    r = dict(host=host, base=host, username=user, password=pw, state='error', status='', exp_ts=None,
             exp_date='', days_left=None, unlimited=False, active_cons=None, max_cons=None,
             trial=None, created='', ping_ms=None, channels=None, server_tz='', message='',
             m3u=f"{host}/get.php?{qs}&type=m3u_plus&output=ts")
    try:
        data, ms, used = _api_fetch(host, qs, timeout, op)
        r['ping_ms'] = ms
        if used != host:
            host = used
            r['base'] = used
            r['m3u'] = f"{host}/get.php?{qs}&type=m3u_plus&output=ts"
            r['scheme_note'] = 'يعمل عبر ' + used.split(':', 1)[0].upper()
    except urllib.error.HTTPError as e:
        r['http_code'] = e.code
        return _m3u_fallback(r, timeout, prev=f'player_api: {_http_reason(e.code)}', opener=op)
    except Exception as e:
        r['state'] = 'offline'
        r['message'] = _net_reason(e)
        return r

    try:
        j = json.loads(data.decode('utf-8', 'replace').strip() or 'null')
    except ValueError:
        j = None
    if isinstance(j, dict) and isinstance(j.get('user_info'), dict):
        _fill_from_api(r, j)
        if r.get('scheme_note') and not r['message']:
            r['message'] = r['scheme_note']
        if count_channels and r['state'] == 'active':
            try:
                _, d2, _ = _get(f"{host}/player_api.php?{qs}&action=get_live_streams",
                                max(timeout, 30), limit=80_000_000, opener=op)
                arr = json.loads(d2.decode('utf-8', 'replace'))
                if isinstance(arr, list):
                    r['channels'] = len(arr)
            except Exception:
                pass
        return r
    r['http_code'] = 'nojson'
    return _m3u_fallback(r, timeout, opener=op)


def _blank_result(**kw):
    r = dict(host='', username='', password='', state='error', status='', exp_ts=None,
             exp_date='', days_left=None, unlimited=False, active_cons=None, max_cons=None,
             trial=None, created='', ping_ms=None, channels=None, server_tz='', message='',
             m3u='', type='xtream')
    r.update(kw)
    return r


_OP_CACHE = {}


def _opener_for(proxy):
    proxy = (proxy or '').strip()
    if not proxy:
        return _OPENER
    op = _OP_CACHE.get(proxy)
    if op:
        return op
    op = _build_opener(proxy)          # صيغة غير مدعومة ⇒ خطأ واضح، ولا نتصل مباشرة بعنوان المستخدم الحقيقي
    _OP_CACHE[proxy] = op
    return op


def check_m3u(url, timeout=DEFAULT_TIMEOUT, proxy=''):
    """فحص رابط قائمة M3U مباشر: يعمل إن أرجع قائمة قنوات صالحة."""
    op = _opener_for(proxy)
    url = url.strip()
    r = _blank_result(type='m3u', host=url, m3u=url, rawM3u='')
    try:
        _, data, ms = _get(url, timeout, limit=4_000_000, opener=op)   # اجلب المحتوى لتخزينه
        r['ping_ms'] = ms
        if b'#EXTM3U' in data or b'#EXTINF' in data:
            r['state'] = 'active_m3u'
            r['message'] = 'قائمة M3U تعمل'
            txt = data.decode('utf-8', 'replace')
            if '\n' in txt:
                txt = txt[:txt.rfind('\n')]              # قُصّ عند آخر سطر كامل
            r['rawM3u'] = txt[:3_000_000]                # خزّن محتوى القائمة لتصدير iptvnator سليم
        else:
            r['state'] = 'invalid'
            r['message'] = 'الرابط لا يُرجع قائمة M3U صالحة'
    except urllib.error.HTTPError as e:
        r['state'] = 'invalid' if e.code in (401, 403, 404, 405, 512) else 'error'
        r['message'] = _http_reason(e.code)
    except Exception as e:
        r['state'] = 'offline'
        r['message'] = _net_reason(e)
    return r


def _parse_stalker_date(v):
    if v in (None, '', 0, '0', 'null', 'None'):
        return None
    ts = _int(v)
    if ts and ts > 10_000_000:
        return ts
    s = str(v).strip()
    for fmt in ('%B %d, %Y, %I:%M %p', '%B %d, %Y, %I:%M%p', '%Y-%m-%d %H:%M:%S',
                '%Y-%m-%d', '%d.%m.%Y', '%B %d, %Y', '%d %B %Y'):
        try:
            return int(datetime.strptime(s, fmt).timestamp())
        except (ValueError, OverflowError):
            pass
    return None


_STALKER_UA = ('Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) '
               'MAG200 stbapp ver: 2 rev: 250 Safari/533.3')


def _st_candidates(portal):
    """مسارات البوابة المحتملة: ما كتبه المستخدم إن كان ملف php، ثم المسارات المعروفة لنفس العنوان."""
    base = portal.strip()
    base = base if base.lower().startswith('http') else 'http://' + base
    p = urllib.parse.urlsplit(base)
    root = f'{p.scheme}://{p.netloc}'
    path = p.path.rstrip('/')
    out = []
    if path.lower().endswith('.php'):
        out.append(base)
        path = path.rsplit('/', 1)[0]
        if path.lower().endswith('/server'):
            path = path[:-7]
    if path.lower().endswith('/c'):                       # /c/ هي صفحة الجهاز، والواجهة بجوارها
        path = path[:-2]
    if path:
        out += [root + path + '/portal.php', root + path + '/server/load.php']
    out += [root + '/portal.php', root + '/stalker_portal/server/load.php', root + '/server/load.php', base]
    return list(dict.fromkeys(out))


_ST_EP = {}              # رابط البوابة كما كتبه المستخدم -> المسار الذي نجح فعلاً


def _st_get(url, portal, mac, op, token=None, timeout=15, limit=12_000_000):
    h = {'User-Agent': _cur_ua() or _STALKER_UA, 'Accept': '*/*',
         'Cookie': f'mac={mac}; stb_lang=en; timezone=America/New_York',
         'X-User-Agent': 'Model: MAG250; Link: WiFi', 'Referer': portal}
    if token:
        h['Authorization'] = 'Bearer ' + token
    t0 = time.time()
    with op.open(urllib.request.Request(url, headers=h), timeout=timeout) as resp:
        return resp.read(limit), int((time.time() - t0) * 1000)


def _st_handshake(portal, mac, op, timeout):
    """مصافحة مع أول مسار يرد كبوابة. يرجع (المسار، الرمز، زمن الاستجابة) أو يرفع أوضح خطأ."""
    ref = portal if portal.lower().startswith('http') else 'http://' + portal
    cands = _st_candidates(portal)
    known = _ST_EP.get(portal)
    if known:
        cands = [known] + [c for c in cands if c != known]
    err, no_token = None, None
    for url in cands:
        try:
            data, ms = _st_get(url + ('&' if '?' in url else '?') + 'type=stb&action=handshake&token=&JsHttpRequest=1-xml',
                               ref, mac, op, None, timeout, 300_000)
        except urllib.error.HTTPError as e:                # هذا المسار غير موجود أو مرفوض — جرّب التالي
            if err is None or (err.code == 404 and e.code != 404):
                err = e
            continue
        try:
            j = json.loads(data.decode('utf-8', 'replace').strip() or 'null')
        except ValueError:
            continue                                       # صفحة ويب وليست واجهة البوابة
        if not isinstance(j, dict) or 'js' not in j:
            continue
        js = j.get('js')
        tok = js.get('token') if isinstance(js, dict) else None
        if tok:
            _ST_EP[portal] = url
            return url, tok, ms
        no_token = no_token or (url, None, ms)
    if no_token:
        return no_token
    if err is not None:
        raise err
    raise RuntimeError('الرابط لا يرد كبوابة ستالكر — تأكد من العنوان')


def check_stalker(portal, mac, timeout=DEFAULT_TIMEOUT, proxy=''):
    """فحص بوابة Stalker/MAC: مصافحة للحصول على رمز ثم جلب معلومات الحساب والانتهاء."""
    op = _opener_for(proxy)
    portal = portal.strip()
    mac = mac.strip().upper()
    ref = portal if portal.lower().startswith('http') else 'http://' + portal
    r = _blank_result(type='stalker', host=portal, username=mac)
    try:
        ep, token, ms = _st_handshake(portal, mac, op, timeout)
        r['ping_ms'] = ms
        r['base'] = ep
        if not token:
            r['state'] = 'invalid'
            r['message'] = 'البوابة لم تُرجع رمز دخول (MAC غير صالح أو محظور)'
            return r
        q = ep + ('&' if '?' in ep else '?')
        try:
            _st_get(q + 'type=stb&action=get_profile&JsHttpRequest=1-xml', ref, mac, op, token, timeout, 300_000)
        except Exception:
            pass
        d2, _ = _st_get(q + 'type=account_info&action=get_main_info&JsHttpRequest=1-xml', ref, mac, op, token, timeout, 300_000)
        try:
            ji = json.loads(d2.decode('utf-8', 'replace').strip() or '{}')
        except ValueError:
            ji = {}
        js = ji.get('js') if isinstance(ji, dict) else None
        js = js if isinstance(js, dict) else {}
        end = js.get('end_date') or js.get('phone') or ''
        r['status'] = 'Active'
        ts = _parse_stalker_date(end)
        if ts:
            r['exp_ts'] = ts
            r['exp_date'] = _fmt_ts(ts)
            r['days_left'] = int((ts - time.time()) // 86400)
            if ts < time.time():
                r['state'] = 'expired'
                r['message'] = 'الاشتراك منتهي'
            else:
                r['state'] = 'active'
                r['message'] = 'بوابة Stalker تعمل'
        else:
            r['state'] = 'active'
            r['message'] = 'بوابة Stalker تعمل' + (f' — انتهاء: {end}' if end else ' (تاريخ الانتهاء غير متاح)')
    except urllib.error.HTTPError as e:
        r['state'] = 'invalid' if e.code in (401, 403, 404, 512) else 'error'
        r['message'] = _http_reason(e.code)
    except RuntimeError as e:
        r['state'] = 'error'
        r['message'] = str(e)
    except Exception as e:
        r['state'] = 'offline'
        r['message'] = _net_reason(e)
    return r


def _xt(host, qs, action, timeout, limit, opener=None, extra=''):
    _, d, _ = _get(f"{host}/player_api.php?{qs}&action={action}{extra}", timeout, limit=limit, opener=opener)
    return json.loads(d.decode('utf-8', 'replace'))


def _cats(host, qs, action, timeout, opener=None):
    try:
        arr = _xt(host, qs, action, timeout, 20_000_000, opener)
        if isinstance(arr, list):
            return {str(c.get('category_id')): c.get('category_name', '')
                    for c in arr if isinstance(c, dict)}
    except Exception:
        pass
    return {}


def _xlsx_cells(data_bytes):
    """يقرأ خلايا أول ورقة في ملف xlsx ويرجع {رقم الصف: {حرف العمود: نص}}."""
    import io
    import zipfile
    import xml.etree.ElementTree as ET
    strip = lambda tag: tag.split('}')[-1]
    z = zipfile.ZipFile(io.BytesIO(data_bytes))
    names = z.namelist()
    shared = []
    if 'xl/sharedStrings.xml' in names:
        root = ET.fromstring(z.read('xl/sharedStrings.xml'))
        for si in root:
            if strip(si.tag) == 'si':
                shared.append(''.join(t.text or '' for t in si.iter() if strip(t.tag) == 't'))
    sheet = next((n for n in names if n.startswith('xl/worksheets/') and n.endswith('.xml')), None)
    rows = {}
    if sheet:
        root = ET.fromstring(z.read(sheet))
        for c in root.iter():
            if strip(c.tag) != 'c':
                continue
            ref = c.get('r') or ''
            col = ''.join(ch for ch in ref if ch.isalpha())
            digits = ''.join(ch for ch in ref if ch.isdigit())
            if not col or not digits:
                continue
            t = c.get('t')
            val = ''
            if t == 's':
                v = next((x for x in c if strip(x.tag) == 'v'), None)
                if v is not None and v.text is not None:
                    try:
                        val = shared[int(v.text)]
                    except (ValueError, IndexError):
                        val = ''
            elif t == 'inlineStr':
                val = ''.join(x.text or '' for x in c.iter() if strip(x.tag) == 't')
            else:
                v = next((x for x in c if strip(x.tag) == 'v'), None)
                val = v.text if (v is not None and v.text is not None) else ''
            rows.setdefault(int(digits), {})[col] = val or ''
    return rows


def _parse_combo(s):
    h = u = p = ''
    lines = [l.strip() for l in re.split(r'[\r\n]+', s or '') if l.strip()]
    labeled = False
    for l in lines:
        m = re.match(r'(?i)^\s*(host|server|url|السيرفر|هوست|الخادم|الرابط)\s*[:=]\s*(.+)$', l)
        if m:
            h = m.group(2).strip(); labeled = True; continue
        m = re.match(r'(?i)^\s*(user\s*name|username|user|login|المستخدم|يوزر)\s*[:=]\s*(.+)$', l)
        if m:
            u = m.group(2).strip(); labeled = True; continue
        m = re.match(r'(?i)^\s*(pass\s*word|password|pass|pwd|كلمة\s*المرور|المرور|باسورد|باس)\s*[:=]\s*(.+)$', l)
        if m:
            p = m.group(2).strip(); labeled = True; continue
    if not labeled and len(lines) >= 3:         # ثلاثة أسطر بلا دلالات → هوست/مستخدم/مرور
        h, u, p = lines[0], lines[1], lines[2]
    return h, u, p


def parse_xlsx(data_bytes):
    """يستخرج (host, user, pass) من ملف إكسل مصدَّر من الأداة أو أي ملف بأعمدة مشابهة."""
    rows = _xlsx_cells(data_bytes)
    if not rows:
        return []
    hdr_rn = min(rows)
    hmap = {}
    for col, txt in rows[hdr_rn].items():
        t = (txt or '').strip().lower()
        if not t:
            continue
        if 'm3u' in t or 'رابط' in t:
            continue
        if any(w in t for w in ['السيرفر', 'host', 'هوست', 'الخادم', 'server', 'dns']):
            hmap.setdefault('host', col)
        elif any(w in t for w in ['المستخدم', 'user', 'يوزر', 'login']):
            hmap.setdefault('user', col)
        elif any(w in t for w in ['كلمة المرور', 'المرور', 'password', 'pass', 'باس']):
            hmap.setdefault('pass', col)
        elif 'دلالة' in t or 'هوست/مستخدم' in t or 'بيانات' in t:
            hmap.setdefault('combo', col)
    out, seen = [], set()
    for rn in sorted(rows):
        if rn == hdr_rn:
            continue
        row = rows[rn]
        h = row.get(hmap.get('host', ''), '')
        u = row.get(hmap.get('user', ''), '')
        p = row.get(hmap.get('pass', ''), '')
        if not (h and u and p) and 'combo' in hmap:
            h2, u2, p2 = _parse_combo(row.get(hmap['combo'], ''))
            h, u, p = h or h2, u or u2, p or p2
        h, u, p = (h or '').strip(), (u or '').strip(), (p or '').strip()
        if not (h and u and p):
            continue
        if not re.match(r'(?i)^https?://', h) and BARE_HOST_RE.match(h):
            h = 'http://' + h.lower().rstrip('/')
        k = (h.lower(), u, p)
        if k not in seen:
            seen.add(k)
            out.append({'host': h, 'username': u, 'password': p})
    return out


def get_streams(host, user, pw, kind, timeout=DEFAULT_TIMEOUT, opener=None):
    """يرجع عناصر نوع واحد (live/vod/series) — للتحميل عند الطلب."""
    host = host.rstrip('/')
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    action = {'live': 'get_live_streams', 'vod': 'get_vod_streams', 'series': 'get_series'}.get(kind, 'get_live_streams')
    idkey = 'series_id' if kind == 'series' else 'stream_id'
    extdef = 'mp4' if kind == 'vod' else 'ts'
    out = {'items': [], 'error': ''}
    try:
        arr = _xt(host, qs, action, max(timeout, 30), 180_000_000, opener)
        if isinstance(arr, list):
            for c in arr:
                if not isinstance(c, dict) or c.get(idkey) is None:
                    continue
                it = {'id': c[idkey], 'name': str(c.get('name', '') or ('#' + str(c[idkey]))),
                      'cat': str(c.get('category_id', ''))}
                ic = c.get('stream_icon') or c.get('cover') or ''
                if ic:
                    it['icon'] = ic
                if c.get('rating') not in (None, '', 0, '0'):
                    it['rating'] = str(c.get('rating'))[:5]
                if c.get('epg_channel_id'):
                    it['epg'] = c.get('epg_channel_id')
                if kind != 'series':
                    it['ext'] = c.get('container_extension') or extdef
                out['items'].append(it)
    except Exception as e:
        out['error'] = _net_reason(e)
    return out


_LCACHE_TTL = 12 * 3600


def _lcache_path(key):
    import hashlib
    d = os.path.join(_DATA_DIR, 'cache')
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, hashlib.sha1(key.encode('utf-8')).hexdigest()[:20] + '.json')


def cached_list(key, fetch, force=False, ok=lambda r: True):
    """يحفظ قوائم السيرفر (القنوات/الأفلام/المسلسلات) على القرص لتفتح فوراً في المرة التالية."""
    path = _lcache_path(key)
    if not force:
        try:
            real = path + '.lock' if os.path.exists(_LOCK_PATH) else path
            if time.time() - os.path.getmtime(real) < _LCACHE_TTL:
                r = _read_secret(path)
                r['cached_at'] = int(os.path.getmtime(real))
                return r
        except Exception:
            pass
    r = fetch()
    if ok(r):
        try:
            _write_secret(path, r)
        except Exception:
            pass
    return r


def get_content(host, user, pw, timeout=DEFAULT_TIMEOUT, opener=None):
    """فتح سريع: تصنيفات الأنواع الثلاثة + عناصر البث المباشر فقط.
    الأفلام والمسلسلات تُحمَّل عند فتح قسمها عبر get_streams."""
    host = host.rstrip('/')
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    res = {'live': {'cats': {}, 'items': []}, 'vod': {'cats': {}},
           'series': {'cats': {}}, 'error': ''}
    res['live']['cats'] = _cats(host, qs, 'get_live_categories', timeout, opener)
    res['vod']['cats'] = _cats(host, qs, 'get_vod_categories', timeout, opener)
    res['series']['cats'] = _cats(host, qs, 'get_series_categories', timeout, opener)
    live = get_streams(host, user, pw, 'live', timeout, opener)
    res['live']['items'] = live['items']
    res['error'] = live.get('error', '')
    return res


def get_series_info(host, user, pw, series_id, timeout=DEFAULT_TIMEOUT, opener=None):
    """يرجع حلقات مسلسل معيّن مرتبة حسب المواسم، مع معلومات المسلسل."""
    host = host.rstrip('/')
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    out = {'episodes': [], 'info': {}, 'error': ''}
    try:
        _, d, _ = _get(f"{host}/player_api.php?{qs}&action=get_series_info"
                       f"&series_id={urllib.parse.quote(str(series_id))}", max(timeout, 30), limit=80_000_000, opener=opener)
        j = json.loads(d.decode('utf-8', 'replace'))
        if isinstance(j, dict) and isinstance(j.get('info'), dict):
            i = j['info']
            out['info'] = {'cover': i.get('cover') or '', 'plot': i.get('plot') or '', 'rating': i.get('rating') or '',
                           'genre': i.get('genre') or '', 'year': str(i.get('releaseDate') or i.get('release_date') or '')[:4]}
        eps = j.get('episodes') if isinstance(j, dict) else None
        if isinstance(eps, dict):
            for season in sorted(eps, key=lambda x: _int(x) if _int(x) is not None else 0):
                for e in eps[season]:
                    if not isinstance(e, dict) or e.get('id') is None:
                        continue
                    ei = e.get('info') if isinstance(e.get('info'), dict) else {}
                    title = e.get('title') or f"S{season}E{e.get('episode_num', '')}"
                    out['episodes'].append({'id': e['id'], 'name': title, 'season': str(season),
                                            'num': e.get('episode_num'), 'plot': ei.get('plot') or '',
                                            'img': ei.get('movie_image') or '', 'dur': ei.get('duration') or '',
                                            'ext': e.get('container_extension') or 'mp4', 'cat': ''})
    except Exception as e:
        out['error'] = _net_reason(e)
    return out


def get_vod_info(host, user, pw, vod_id, timeout=DEFAULT_TIMEOUT, opener=None):
    host = host.rstrip('/')
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    out = {'info': {}, 'error': ''}
    try:
        j = _xt(host, qs, 'get_vod_info', max(timeout, 20), 8_000_000, opener,
                extra=f"&vod_id={urllib.parse.quote(str(vod_id))}")
        i = (j.get('info') if isinstance(j, dict) else None) or {}
        out['info'] = {'cover': i.get('movie_image') or i.get('cover_big') or '', 'plot': i.get('plot') or i.get('description') or '',
                       'duration': i.get('duration') or '', 'rating': i.get('rating') or '', 'genre': i.get('genre') or '',
                       'year': str(i.get('releasedate') or i.get('release_date') or '')[:4],
                       'cast': i.get('cast') or i.get('actors') or '', 'director': i.get('director') or ''}
        md = (j.get('movie_data') if isinstance(j, dict) else None) or {}
        if isinstance(md, dict) and md.get('container_extension'):
            out['ext'] = str(md.get('container_extension')).lstrip('.').lower()
    except Exception as e:
        out['error'] = _net_reason(e)
    return out


def vod_resolve(d, vod_id, exts, timeout=12, kind='vod'):
    """بعض السيرفرات ترفض الفيلم إن طُلب بامتداد غير امتداده الحقيقي (فتظهر 401/404):
    يجرّب الامتدادات واحداً تلو الآخر بطلب صغير ويرجع أول امتداد يعطي بثاً فعلياً."""
    host = str(d.get('host') or '').rstrip('/')
    op = _opener_for(str(d.get('proxy') or ''))
    tried = []
    seen = set()
    for ext in exts:
        ext = str(ext or '').lstrip('.').lower()
        if not ext or ext in seen:
            continue
        seen.add(ext)
        url = _direct_url(host, d.get('username', ''), d.get('password', ''), vod_id, ext, 'series' if kind == 'series' else 'vod')
        row = {'ext': ext, 'status': None, 'ok': False}
        try:
            req = urllib.request.Request(url, headers={'User-Agent': _cur_ua() or UA, 'Range': 'bytes=0-8191',
                                                       'Accept': '*/*', 'Connection': 'close'})
            with op.open(req, timeout=timeout) as r:
                row['status'] = r.status
                ctype = (r.headers.get('Content-Type') or '').lower()
                head = r.read(4096)
                row['ok'] = r.status in (200, 206) and 'text/html' not in ctype and len(head) > 0 \
                    and not head.lstrip().startswith((b'<', b'{'))
        except urllib.error.HTTPError as e:
            row['status'] = e.code
        except Exception as e:
            row['status'] = _net_reason(e)[:60]
        tried.append(row)
        if row['ok']:
            return {'ext': ext, 'tried': tried}
        time.sleep(0.6)                                    # لا تفتح اتصالين معاً
    return {'ext': '', 'tried': tried}


def get_epg(host, user, pw, stream_id, timeout=DEFAULT_TIMEOUT, opener=None):
    """البرنامج الحالي والتالي لقناة (get_short_epg)."""
    host = host.rstrip('/')
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    out = {'items': [], 'error': ''}

    def b64(v):
        try:
            return base64.b64decode(v + '=' * (-len(str(v)) % 4)).decode('utf-8', 'replace')
        except Exception:
            return str(v or '')
    try:
        j = _xt(host, qs, 'get_short_epg', timeout, 2_000_000, opener,
                extra=f"&stream_id={urllib.parse.quote(str(stream_id))}&limit=4")
        for e in ((j.get('epg_listings') if isinstance(j, dict) else None) or []):
            if isinstance(e, dict):
                out['items'].append({'title': b64(e.get('title', '')), 'desc': b64(e.get('description', ''))[:300],
                                     'start': _int(e.get('start_timestamp')), 'end': _int(e.get('stop_timestamp'))})
    except Exception as e:
        out['error'] = _net_reason(e)
    return out


def _direct_url(host, user, pw, sid, ext, kind):
    seg = {'live': 'live', 'vod': 'movie', 'movie': 'movie', 'series': 'series'}.get(kind, 'live')
    return (f"{host.rstrip('/')}/{seg}/{urllib.parse.quote(user)}/"
            f"{urllib.parse.quote(pw)}/{sid}.{str(ext).lstrip('.')}")


def _xesc(v):
    return (str(v).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            .replace('"', '&quot;').replace("'", '&apos;'))


def _col(i):
    s = ''
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


_XLSX_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="3">
<font><sz val="11"/><name val="Calibri"/></font>
<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
<font><sz val="11"/><color rgb="FF1F2937"/><name val="Calibri"/></font>
</fonts>
<fills count="7">
<fill><patternFill patternType="none"/></fill>
<fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF374151"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD1FAE5"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFEF3C7"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFEE2E2"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFEDE9FE"/></patternFill></fill>
</fills>
<borders count="2">
<border><left/><right/><top/><bottom/><diagonal/></border>
<border><left style="thin"><color rgb="FFD1D5DB"/></left><right style="thin"><color rgb="FFD1D5DB"/></right><top style="thin"><color rgb="FFD1D5DB"/></top><bottom style="thin"><color rgb="FFD1D5DB"/></bottom></border>
</borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="10">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment horizontal="right" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="3" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="4" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="5" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="6" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="top" wrapText="1"/></xf>
</cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>"""

_STATE_AR = {'active': 'يعمل', 'active_m3u': 'يعمل (بدون تاريخ)', 'expired': 'منتهي',
             'invalid': 'بيانات خاطئة', 'blocked': 'محظور/معطّل', 'offline': 'لا يستجيب',
             'error': 'خطأ', 'pending': 'لم يُفحص', 'checking': 'جاري الفحص'}
_STATE_XF = {'active': 3, 'active_m3u': 3, 'expired': 4, 'invalid': 5, 'blocked': 5,
             'offline': 6, 'error': 6, 'pending': 2, 'checking': 2}


def _cell(ref, xf, val, num=False):
    if val is None or val == '':
        return f'<c r="{ref}" s="{xf}"/>'
    if num:
        return f'<c r="{ref}" s="{xf}"><v>{_xesc(val)}</v></c>'
    return f'<c r="{ref}" s="{xf}" t="inlineStr"><is><t xml:space="preserve">{_xesc(val)}</t></is></c>'


def build_xlsx(rows):
    heads = ['الحالة', 'السيرفر', 'المستخدم', 'كلمة المرور', 'تاريخ الانتهاء', 'المتبقي (أيام)',
             'الاتصالات', 'تاريخ الإنشاء', 'الاستجابة (ms)', 'ملاحظات', 'رابط M3U',
             'البيانات (هوست/مستخدم/مرور)', 'البيانات مع الدلالة', 'محتوى للكبار']
    widths = [17, 34, 18, 18, 18, 14, 12, 14, 14, 40, 52, 40, 44, 14]
    xml = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
           '<sheetViews><sheetView rightToLeft="1" tabSelected="1" workbookViewId="0">',
           '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>',
           '</sheetView></sheetViews>',
           '<sheetFormatPr defaultRowHeight="16"/>',
           '<cols>']
    for i, w in enumerate(widths):
        xml.append(f'<col min="{i+1}" max="{i+1}" width="{w}" customWidth="1"/>')
    xml.append('</cols><sheetData>')
    xml.append('<row r="1" ht="22" customHeight="1">')
    for i, h in enumerate(heads):
        xml.append(_cell(f'{_col(i)}1', 1, h))
    xml.append('</row>')
    for ri, r in enumerate(rows, start=2):
        st = r.get('state', '')
        unlimited = r.get('unlimited')
        dl = r.get('days_left')
        days = 'غير محدود' if unlimited else ('' if dl is None else dl)
        mx, ac = r.get('max_cons'), r.get('active_cons')
        conns = f"{ac if ac is not None else '?'} / {mx if mx is not None else '?'}" if (mx is not None or ac is not None) else ''
        exp = r.get('exp_date') or ('غير محدود' if unlimited else '')
        vals = [
            (_STATE_XF.get(st, 2), _STATE_AR.get(st, st), False),
            (7, r.get('host', ''), False),
            (7, r.get('username', ''), False),
            (7, r.get('password', ''), False),
            (8, exp, False),
            (8, days, isinstance(days, (int, float))),
            (8, conns, False),
            (8, r.get('created', ''), False),
            (8, r.get('ping_ms'), isinstance(r.get('ping_ms'), (int, float))),
            (2, r.get('message', ''), False),
            (7, r.get('m3u', ''), False),
            (9, '\n'.join([r.get('host', ''), r.get('username', ''), r.get('password', '')]), False),
            (9, 'Host: ' + r.get('host', '') + '\nUser: ' + r.get('username', '') + '\nPass: ' + r.get('password', ''), False),
            (8, ('نعم 🔞' if (r.get('adult') or {}).get('adult') else ('لا' if r.get('adult') else '')), False),
        ]
        cells = [_cell(f'{_col(i)}{ri}', xf, val, num=num) for i, (xf, val, num) in enumerate(vals)]
        xml.append(f'<row r="{ri}" ht="48" customHeight="1">' + ''.join(cells) + '</row>')
    last = _col(len(heads) - 1)
    xml.append('</sheetData>')
    fref = f'A1:{last}{max(1, len(rows) + 1)}'
    xml.append(f'<autoFilter ref="{fref}"/>')
    xml.append('</worksheet>')
    sheet = ''.join(xml)

    import io
    import zipfile
    buf = io.BytesIO()
    z = zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED)
    z.writestr('[Content_Types].xml',
               '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
               '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
               '<Default Extension="xml" ContentType="application/xml"/>'
               '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
               '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
               '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
               '</Types>')
    z.writestr('_rels/.rels',
               '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
               '</Relationships>')
    z.writestr('xl/workbook.xml',
               '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
               'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
               '<sheets><sheet name="السيرفرات" sheetId="1" r:id="rId1"/></sheets>'
               '<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">'
               f"'السيرفرات'!$A$1:${last}${max(1, len(rows) + 1)}</definedName></definedNames></workbook>")
    z.writestr('xl/_rels/workbook.xml.rels',
               '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
               '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
               '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
               '</Relationships>')
    z.writestr('xl/styles.xml', _XLSX_STYLES)
    z.writestr('xl/worksheets/sheet1.xml', sheet)
    z.close()
    return buf.getvalue()


_IPV4_PORT = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})')
_PROXY_LISTS = [
    'https://www.proxy-list.download/api/v1/get?type=http',
    'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
    'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
    'https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt',
]


_CC_NAMES = {'eg': 'مصر', 'sa': 'السعودية', 'us': 'أمريكا', 'gb': 'بريطانيا',
             'de': 'ألمانيا', 'nl': 'هولندا', 'fr': 'فرنسا'}


def _proxy_sources(cc):
    c = (cc or 'any').lower()
    scrape = (f'https://api.proxyscrape.com/v2/?request=getproxies&protocol=http'
              f'&timeout=8000&country={"all" if c == "any" else c}&ssl=all&anonymity=all')
    if c == 'any':
        return [scrape] + _PROXY_LISTS      # أي دولة: كل المصادر
    return [scrape]                          # دولة محددة: المصدر المفلتر بالدولة فقط


def _fetch_text(url, opener, timeout=15, limit=5_000_000):
    with opener.open(urllib.request.Request(url, headers={'User-Agent': _cur_ua() or UA}), timeout=timeout) as r:
        return r.read(limit).decode('utf-8', 'replace')


def gather_proxies(cc='any', cap=160):
    direct = _build_opener('')
    out, seen = [], set()
    for u in _proxy_sources(cc):
        try:
            txt = _fetch_text(u, direct)
        except Exception:
            continue
        for m in _IPV4_PORT.finditer(txt):
            hp = m.group(1) + ':' + m.group(2)
            if hp not in seen:
                seen.add(hp)
                out.append(hp)
        if len(out) >= cap:
            break
    return out[:cap]


def _test_proxy_hp(hp, timeout=6):
    try:
        op = _build_opener('http://' + hp)
        with op.open(urllib.request.Request('http://api.ipify.org/?format=json',
                                            headers={'User-Agent': _cur_ua() or UA}), timeout=timeout) as r:
            return json.loads(r.read(2000).decode('utf-8', 'replace')).get('ip')
    except Exception:
        return None


def _geo(ip):
    try:
        direct = _build_opener('')
        txt = _fetch_text(f'http://ip-api.com/json/{ip}?fields=country,countryCode', direct, timeout=8, limit=2000)
        return json.loads(txt)
    except Exception:
        return {}


def find_working_proxy(cc='any', budget=45, apply=True):
    want = (cc or 'any').lower()
    want = '' if want == 'any' else want
    cname = _CC_NAMES.get(want, want.upper())
    cands = gather_proxies(cc)
    if not cands:
        if want:
            return {'ok': False, 'reason': f'لا توجد قائمة بروكسي متاحة لـ{cname} الآن — جرّب «أي دولة» أو أدخل بروكسي يدوياً.'}
        return {'ok': False, 'reason': 'تعذّر جلب قوائم البروكسي — تحقق من الإنترنت وحاول مجدداً.'}
    start = time.time()
    found = None
    other = None
    ex = ThreadPoolExecutor(max_workers=40)
    futs = {ex.submit(_test_proxy_hp, hp): hp for hp in cands}
    try:
        for f in as_completed(futs):
            if time.time() - start > budget:
                break
            ip = f.result()
            if not ip:
                continue
            hp = futs[f]
            if not want:
                found = (hp, ip, {})
                break
            info = _geo(ip)                              # تحقّق من بلد البروكسي فعلياً
            if (info.get('countryCode', '') or '').lower() == want:
                found = (hp, ip, info)
                break
            other = other or (hp, ip, info)             # يعمل لكن بدولة أخرى
    finally:
        ex.shutdown(wait=False)
    if not found:
        if want and other:
            return {'ok': False, 'reason': f'لم أجد بروكسي يعمل في {cname} الآن (المتاح من دول أخرى فقط). حاول مجدداً أو أدخل بروكسي {cname} يدوياً.'}
        return {'ok': False, 'reason': f'جرّبت {len(cands)} بروكسي ولم يعمل أيٌّ منها الآن — حاول مرة أخرى بعد قليل.'}
    hp, ip, info = found
    url = 'http://' + hp
    if apply:
        apply_proxy(url)
        save_cfg({'proxy': url})
    return {'ok': True, 'proxy': url, 'ip': ip,
            'country': info.get('country', ''), 'cc': info.get('countryCode', ''),
            'tested': len(cands)}


def find_proxies(cc='us', count=5, budget=55):
    """يرجع عدة بروكسيات تعمل (مع التحقق من الدولة) لإعادة التجربة عبرها."""
    want = (cc or 'any').lower()
    want = '' if want == 'any' else want
    cands = gather_proxies(cc)
    out = {'ok': False, 'proxies': [], 'reason': ''}
    if not cands:
        out['reason'] = 'تعذّر جلب قوائم البروكسي.'
        return out
    start = time.time()
    found = []
    ex = ThreadPoolExecutor(max_workers=50)
    futs = {ex.submit(_test_proxy_hp, hp): hp for hp in cands}
    try:
        for f in as_completed(futs):
            if time.time() - start > budget or len(found) >= count:
                break
            ip = f.result()
            if not ip:
                continue
            hp = futs[f]
            if want:
                info = _geo(ip)
                if (info.get('countryCode', '') or '').lower() != want:
                    continue
            found.append('http://' + hp)
    finally:
        ex.shutdown(wait=False)
    out['ok'] = bool(found)
    out['proxies'] = found
    if not found:
        out['reason'] = f'لم أجد بروكسي {_CC_NAMES.get(want, want.upper()) or ""} يعمل الآن.'
    return out


# ----------------------------------------------------------------------------
#  السجل، القيود، الفحص العميق، التفاصيل، Stalker، ffmpeg، المشغّلات الخارجية
# ----------------------------------------------------------------------------
_REG = {}
_REG_LOCK = threading.Lock()


def reg_server(d):
    """يسجّل بيانات سيرفر في الذاكرة ويرجع معرّفاً قصيراً، فلا تظهر كلمات المرور في روابط الوسيط."""
    t = str(d.get('type') or 'xtream')
    srv = {'type': t, 'proxy': str(d.get('proxy') or '').strip(),
           'host': str(d.get('host') or d.get('portal') or d.get('url') or '').strip().rstrip('/'),
           'username': str(d.get('username') or ''), 'password': str(d.get('password') or ''),
           'mac': str(d.get('mac') or '').strip().upper(), 'ua': str(d.get('ua') or '').strip()[:300]}
    sid = hashlib.sha1('|'.join([t, srv['host'], srv['username'], srv['password'], srv['mac'], srv['proxy'], srv['ua']])
                       .encode('utf-8')).hexdigest()[:12]
    with _REG_LOCK:
        _REG[sid] = srv
    return sid


_DOM_SEMS = {}
_DOM_LOCK = threading.Lock()


def _dom_key(host):
    h = str(host or '').strip()
    try:
        return (urllib.parse.urlsplit(h if '://' in h else 'http://' + h).hostname or h).lower()
    except ValueError:
        return h.lower()


def _dom_sem(host):
    """حد أقصى للفحوص المتزامنة على نفس النطاق حتى لا يحظر السيرفر عنواننا."""
    n = max(1, min(10, int(get_settings().get('per_domain') or 2)))
    k = _dom_key(host)
    with _DOM_LOCK:
        cur = _DOM_SEMS.get(k)
        if cur is None or cur[0] != n:
            cur = (n, threading.Semaphore(n))
            _DOM_SEMS[k] = cur
        return cur[1]


_DEEP_LOCKS = {}


def _deep_lock(key):
    with _DOM_LOCK:
        return _DEEP_LOCKS.setdefault(key, threading.Lock())


def hist_key(typ, d):
    if typ == 'stalker':
        return 'stalker|' + _dom_key(d.get('portal')) + '|' + str(d.get('mac') or '').upper()
    if typ == 'm3u':
        return 'm3u|' + str(d.get('url') or '').lower().rstrip('/')
    import hashlib
    pw = hashlib.sha1(str(d.get('password') or '').encode('utf-8')).hexdigest()[:10]
    return str(d.get('host') or '').lower().rstrip('/') + '|' + str(d.get('username') or '') + '|' + pw


# ---------------- الفحص العميق للبث ----------------
def _looks_ts(buf):
    """مزامنة MPEG-TS: بايت 0x47 كل 188 بايت (4 مرات متتالية على الأقل)."""
    n = len(buf)
    for off in range(0, min(188, n)):
        if buf[off] != 0x47:
            continue
        k = 1
        good = True
        while off + 188 * k < n and k < 6:
            if buf[off + 188 * k] != 0x47:
                good = False
                break
            k += 1
        if good and k >= 4:
            return True
    return False


def _probe_why(e):
    if isinstance(e, urllib.error.HTTPError):
        return 'القناة غير متوفرة (404)' if e.code == 404 else _http_reason(e.code)
    return _net_reason(e)


def _err_kind(e):
    """تصنيف سبب الفشل: busy = رفض أو انشغال مؤقت، slow = بطء، dead = القناة نفسها لا تبث."""
    if isinstance(e, urllib.error.HTTPError):
        return 'dead' if e.code in (400, 404, 405, 406, 410, 415) else 'busy'
    return 'slow' if _net_reason(e) == 'انتهت مهلة الاتصال' else 'busy'


def _probe_open(url, op, timeout, srv):
    """يفتح الرابط. مع srv نستخدم طريقة المشغّل نفسها (يجرّب عدة هويات عند الرفض)."""
    if srv is not None:
        resp, err = open_upstream(url, srv, timeout=timeout)
        if resp is None:
            raise err
        return resp
    return op.open(urllib.request.Request(url, headers={'User-Agent': _cur_ua() or UA, 'Accept': '*/*', 'Connection': 'close'}),
                   timeout=timeout)


def _probe_sample(url, op, timeout, read_secs=4.0, max_bytes=700_000, srv=None):
    res = {'ok': False, 'ttfb': None, 'kbps': None, 'why': '', 'kind': 'dead'}
    t0 = time.time()
    try:
        resp = _probe_open(url, op, timeout, srv)
    except Exception as e:
        res['why'] = _probe_why(e)
        res['kind'] = _err_kind(e)
        return res
    try:
        ctype = (resp.headers.get('Content-Type') or '').lower()
        buf = bytearray()
        first = None
        deadline = time.time() + max(read_secs, timeout)      # ينتظر أول دفعة حتى المهلة، ثم يقيس read_secs فقط
        rd = getattr(resp, 'read1', None) or resp.read
        try:
            while len(buf) < max_bytes and time.time() < deadline:
                chunk = rd(32768)
                if not chunk:
                    break
                if first is None:
                    first = time.time()
                    res['ttfb'] = int((first - t0) * 1000)
                    deadline = first + read_secs
                buf += chunk
        except Exception as e:
            if first is None:
                res['why'] = _net_reason(e)
                res['kind'] = _err_kind(e)
                return res
        if first is None:
            res['why'] = 'السيرفر لم يُرسل أي بيانات'
            return res
        dur = max(time.time() - first, 0.2)
        res['kbps'] = int(len(buf) * 8 / dur / 1000)
        head = bytes(buf[:64]).lstrip().lower()
        if 'text/html' in ctype or head.startswith(b'<!doctype') or head.startswith(b'<html'):
            res['why'] = 'الرد صفحة نصية وليس بثاً'
        elif _looks_ts(bytes(buf)):
            res['ok'] = True
        elif bytes(buf[:7]) == b'#EXTM3U':
            res['ok'] = True
        elif len(buf) >= 100_000 and ('video' in ctype or 'octet' in ctype or 'mpegurl' in ctype):
            res['ok'] = True
        else:
            res['why'] = 'محتوى غير معروف أو قصير جداً'
        return res
    finally:
        try:
            resp.close()
        except Exception:
            pass


def _probe_hls(url, op, timeout, depth=0, srv=None):
    """قناة بصيغة m3u8: نقرأ القائمة ثم أول مقطع فيها ونتأكد أنه بث فعلي."""
    res = {'ok': False, 'ttfb': None, 'kbps': None, 'why': '', 'kind': 'dead'}
    t0 = time.time()
    try:
        resp = _probe_open(url, op, timeout, srv)
        try:
            final = resp.geturl() or url
            txt = resp.read(400_000).decode('utf-8', 'replace')
        finally:
            resp.close()
    except Exception as e:
        res['why'] = _probe_why(e)
        res['kind'] = _err_kind(e)
        return res
    res['ttfb'] = int((time.time() - t0) * 1000)
    if not txt.lstrip().startswith('#EXTM3U'):
        res['why'] = 'رد m3u8 غير صالح'
        return res
    uris = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.startswith('#')]
    if not uris:
        res['why'] = 'قائمة m3u8 فارغة'
        return res
    nxt = urllib.parse.urljoin(final, uris[0])
    if '#EXT-X-STREAM-INF' in txt and depth < 2:                  # قائمة جودات — ننزل لأول جودة
        r2 = _probe_hls(nxt, op, timeout, depth + 1, srv)
        if r2['ttfb'] is None:
            r2['ttfb'] = res['ttfb']
        return r2
    seg = _probe_sample(nxt, op, timeout, read_secs=3.0, max_bytes=600_000, srv=srv)
    if not seg['ok'] and seg['kbps'] and seg['kbps'] > 0 and seg['why'].startswith('محتوى غير معروف'):
        seg['ok'] = True                                          # مقطع fMP4/AAC — بيانات تصل فعلاً
        seg['why'] = ''
    seg['ttfb'] = res['ttfb']
    return seg


_DIVIDER_RE = re.compile(r'(?:#{2,}|={3,}|-{3,}|\*{3,}|_{3,}|~{3,}|•{2,}|▬|━|═)')     # صفوف عناوين داخل القائمة وليست قنوات


def _is_channel(c):
    return isinstance(c, dict) and c.get('stream_id') is not None and not _DIVIDER_RE.search(str(c.get('name') or ''))


def _pick_preferred(chans, terms, n=3):
    """قنوات المستخدم المفضلة للاختبار: قناة لكل اسم بالتناوب حتى n قنوات."""
    groups = []
    for t in terms:
        k = _norm(t)
        g = [c for c in chans if len(k) >= 2 and k in _norm(c.get('name'))]
        g.sort(key=lambda c: len(str(c.get('name') or '')))        # الاسم الأقرب أولاً
        if g:
            groups.append(g)
    out, seen, i = [], set(), 0
    while len(out) < n and any(i < len(g) for g in groups):
        for g in groups:
            if i < len(g) and str(g[i]['stream_id']) not in seen and len(out) < n:
                seen.add(str(g[i]['stream_id']))
                out.append(g[i])
        i += 1
    return out


def deep_check(host, user, pw, timeout=DEFAULT_TIMEOUT, proxy='', samples=5, prefer=None):
    """يجرّب بث قنوات فعلياً (قنوات المستخدم المحددة أولاً ثم عشوائية) ويقيس جودة البث، بطريقة المشغّل نفسها.
    قناة واحدة في كل مرة لاحترام حد الاتصالات، ويتوقف بعد نجاح قناتين."""
    base = host.rstrip('/')
    op = _opener_for(proxy)
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    out = {'quality': 'none', 'ok': 0, 'total': 0, 'ttfb_ms': None, 'kbps': None, 'samples': [], 'message': ''}
    fmts = ['ts', 'm3u8']
    prefer = [t.strip() for t in (re.split(r'[,،;\n]+', prefer) if isinstance(prefer, str) else (prefer or [])) if t.strip()]
    srv = {'proxy': proxy, 'ua': _cur_ua()}
    pause = 0.5
    with _deep_lock(base.lower() + '|' + user):
        try:
            _, d, _ = _get(f"{base}/player_api.php?{qs}", timeout, opener=op)
            j = json.loads(d.decode('utf-8', 'replace'))
            ui = (j.get('user_info') or {}) if isinstance(j, dict) else {}
            fm = [str(x).lower() for x in (ui.get('allowed_output_formats') or []) if x]
            if fm:
                fmts = [f for f in ('ts', 'm3u8') if f in fm] or ['ts', 'm3u8']
            ac, mc = _int(ui.get('active_cons')), _int(ui.get('max_connections'))
            if mc == 1:
                pause = 1.2                                # امنح السيرفر وقتاً ليغلق الاتصال السابق
            if mc and ac is not None and ac >= mc:
                out['quality'] = 'unknown'
                out['message'] = 'كل الاتصالات مستخدمة حالياً — تم تخطي فحص البث لتجنب قطع المشاهدة'
                return out
        except Exception:
            pass
        picks, pref_n, list_err = [], 0, None
        if prefer:
            try:
                arr = _xt(base, qs, 'get_live_streams', max(timeout, 30), 60_000_000, op)
                arr = [c for c in arr if _is_channel(c)] if isinstance(arr, list) else []
                picks = _pick_preferred(arr, prefer)
                pref_n = len(picks)
                got = {str(c['stream_id']) for c in picks}
                rest = [c for c in arr if str(c['stream_id']) not in got]
                picks += random.sample(rest, min(len(rest), max(0, samples - pref_n)))
            except Exception as e:
                list_err = e
        if not picks:
            try:
                cats = _xt(base, qs, 'get_live_categories', timeout, 5_000_000, op)
                ids = [str(c.get('category_id')) for c in cats if isinstance(c, dict) and c.get('category_id') is not None]
                random.shuffle(ids)
                extra, got = [], set()
                for cid in ids[:10]:
                    if len(picks) >= samples:
                        break
                    try:
                        arr = _xt(base, qs, 'get_live_streams', timeout, 6_000_000, op, extra=f'&category_id={cid}')
                    except Exception:
                        continue
                    arr = [c for c in arr if _is_channel(c)] if isinstance(arr, list) else []
                    arr = [c for c in arr if str(c['stream_id']) not in got]
                    if arr:
                        random.shuffle(arr)
                        picks.append(arr[0])
                        got.add(str(arr[0]['stream_id']))
                        extra += arr[1:samples]
                extra = list({str(c['stream_id']): c for c in extra if str(c['stream_id']) not in got}.values())
                random.shuffle(extra)
                picks += extra[:max(0, samples - len(picks))]      # تصنيفات قليلة: أكمل العدد من نفسها
            except Exception:
                pass
        if not picks and not prefer:
            try:
                arr = _xt(base, qs, 'get_live_streams', max(timeout, 30), 60_000_000, op)
                arr = [c for c in arr if _is_channel(c)] if isinstance(arr, list) else []
                random.shuffle(arr)
                picks = arr[:samples]
            except Exception as e:
                list_err = e
        if not picks:
            if list_err is not None:                       # لم نصل إلى القائمة أصلاً — لا نحكم على البث
                out['quality'] = 'unknown'
                out['message'] = 'تعذّر جلب قائمة القنوات: ' + _net_reason(list_err)
            else:
                out['message'] = 'لا توجد قنوات مباشرة على هذا الحساب'
            return out
        good = busy = 0
        t_end = time.time() + max(75, timeout * 4)
        for i, c in enumerate(picks[:samples]):
            fails, r = [], None
            for ext in fmts:                               # ts ثم m3u8 — كما يفعل المشغل
                url = _direct_url(base, user, pw, c['stream_id'], ext, 'live')
                tmo = min(max(timeout, 12), 20)
                r = _probe_hls(url, op, tmo, srv=srv) if ext == 'm3u8' else _probe_sample(url, op, tmo, srv=srv)
                r['fmt'] = ext
                if r['ok']:
                    break
                fails.append(r)
                time.sleep(pause)
                if r['kind'] == 'slow':                    # الصيغة الثانية ستنتظر المهلة نفسها
                    break
            if not r['ok']:                                # احفظ أهم سبب: الرفض المؤقت أهم من «غير موجود»
                r = next((x for k in ('busy', 'slow', 'dead') for x in fails if x['kind'] == k), r)
            r['name'] = str(c.get('name') or c['stream_id'])[:60]
            r['pref'] = i < pref_n
            out['samples'].append(r)
            if r['ok']:
                good += 1
                if good >= 2:
                    break
            elif r['kind'] == 'busy':
                busy += 1
                if busy >= 3 and not good:                 # السيرفر يرفض — لا داعي للإلحاح
                    break
            if time.time() > t_end:
                break
            time.sleep(pause)
    tot = len(out['samples'])
    oks = [x for x in out['samples'] if x['ok']]
    out['total'], out['ok'] = tot, len(oks)
    if oks:
        tt = [x['ttfb'] for x in oks if x['ttfb'] is not None]
        kk = [x['kbps'] for x in oks if x['kbps'] is not None]
        out['ttfb_ms'] = int(sum(tt) / len(tt)) if tt else None
        out['kbps'] = int(sum(kk) / len(kk)) if kk else None
        if len(oks) == tot and (out['ttfb_ms'] or 0) < 3000 and (out['kbps'] or 0) >= 1500:
            out['quality'] = 'excellent'
        elif len(oks) * 2 >= tot and (out['kbps'] or 0) >= 500:
            out['quality'] = 'good'
        else:
            out['quality'] = 'weak'
        out['message'] = f"{len(oks)} من {tot} قنوات تبث فعلاً"
    else:
        kinds = [x['kind'] for x in out['samples']]
        why = next((x['why'] for k in ('busy', 'slow', 'dead') for x in out['samples'] if x['kind'] == k), '')
        if 'busy' in kinds:
            out['quality'] = 'unknown'
            out['message'] = 'السيرفر رفض فحص البث أو كان مشغولاً (' + why + ') — جرّب التشغيل مباشرة'
        elif kinds.count('slow') * 2 >= len(kinds):
            out['quality'] = 'unknown'
            out['message'] = 'السيرفر بطيء جداً في بدء البث — جرّب التشغيل مباشرة'
        else:
            out['message'] = f'لم تبث أي من {tot} قنوات مجرّبة — ' + (why or 'لا توجد قناة تبث')
    if prefer:
        out['message'] += f' (منها {sum(1 for x in out["samples"] if x.get("pref"))} من قنواتك المحددة)' if pref_n \
            else ' (قنواتك المحددة غير موجودة على هذا السيرفر)'
    return out


# ---------------- تفاصيل السيرفر ----------------
_DETAIL_CACHE = {}


def get_details(host, user, pw, timeout=DEFAULT_TIMEOUT, proxy=''):
    base = host.rstrip('/')
    ck = (base, user, proxy)
    c = _DETAIL_CACHE.get(ck)
    if c and time.time() - c[0] < 600:
        return c[1]
    op = _opener_for(proxy)
    qs = urllib.parse.urlencode({'username': user, 'password': pw})
    out = {'counts': {}, 'ip': '', 'country': '', 'https': None, 'formats': [], 'protocol': '', 'error': ''}
    try:
        hn = urllib.parse.urlsplit(base).hostname
        out['ip'] = socket.gethostbyname(hn) if hn else ''
        if out['ip']:
            out['country'] = (_geo(out['ip']) or {}).get('country', '')
    except Exception:
        pass
    try:
        _, d, _ = _get(f"{base}/player_api.php?{qs}", timeout, opener=op)
        j = json.loads(d.decode('utf-8', 'replace'))
        si = (j.get('server_info') or {}) if isinstance(j, dict) else {}
        ui = (j.get('user_info') or {}) if isinstance(j, dict) else {}
        fm = ui.get('allowed_output_formats')
        out['formats'] = [str(x) for x in fm] if isinstance(fm, list) else []
        out['protocol'] = str(si.get('server_protocol') or '')
        hp = si.get('https_port')
        if base.lower().startswith('https://'):
            out['https'] = True
        elif hp:
            try:
                hn = urllib.parse.urlsplit(base).hostname
                _get(f"https://{hn}:{hp}/player_api.php?{qs}", min(timeout, 8), limit=2000, opener=op)
                out['https'] = True
            except urllib.error.HTTPError:
                out['https'] = True
            except Exception:
                out['https'] = False
    except Exception as e:
        out['error'] = _net_reason(e)

    def cnt(k, action):
        try:
            arr = _xt(base, qs, action, max(timeout, 30), 250_000_000, op)
            out['counts'][k] = len(arr) if isinstance(arr, list) else None
        except Exception:
            out['counts'][k] = None
    ths = [threading.Thread(target=cnt, args=(k, a)) for k, a in
           (('live', 'get_live_streams'), ('vod', 'get_vod_streams'), ('series', 'get_series'))]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    _DETAIL_CACHE[ck] = (time.time(), out)
    return out


# ---------------- Stalker: جلب القنوات وروابط البث ----------------
def _st_req(portal, mac, qs, token=None, timeout=15, proxy=''):
    ep = _ST_EP.get(portal.strip()) or _st_candidates(portal)[0]
    ref = portal if portal.lower().startswith('http') else 'http://' + portal
    data, _ = _st_get(ep + ('&' if '?' in ep else '?') + qs, ref, mac, _opener_for(proxy), token, timeout)
    return json.loads(data.decode('utf-8', 'replace').strip() or '{}')


_ST_TOK = {}


def _st_token(portal, mac, proxy='', timeout=15, force=False):
    k = (portal, mac, proxy)
    c = _ST_TOK.get(k)
    if c and not force and time.time() - c[1] < 480:
        return c[0]
    _, tok, _ = _st_handshake(portal.strip(), mac, _opener_for(proxy), timeout)
    if not tok:
        raise RuntimeError('المصافحة فشلت — MAC غير صالح أو محظور')
    try:
        _st_req(portal, mac, 'type=stb&action=get_profile&JsHttpRequest=1-xml', tok, timeout, proxy)
    except Exception:
        pass
    _ST_TOK[k] = (tok, time.time())
    return tok

# ---------------- البحث داخل قنوات السيرفرات ----------------
_CH_CACHE = {}           # مفتاح السيرفر -> (الوقت، القائمة)
_CH_LOCK = threading.Lock()
_CH_TTL = 30 * 60


def _norm(s):
    """توحيد النص للبحث: حروف صغيرة، بدون مسافات ورموز، وتوحيد الألف والتاء المربوطة والياء."""
    s = str(s or '').lower()
    s = s.translate(str.maketrans({'أ': 'ا', 'إ': 'ا', 'آ': 'ا', 'ة': 'ه', 'ى': 'ي', 'ؤ': 'و', 'ئ': 'ي'}))
    return re.sub(r'[^0-9a-zء-ي]+', '', s)


def _parse_m3u_text(text):
    items, cur = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#EXTINF'):
            g = re.search(r'group-title="([^"]*)"', line, re.I)
            nm = line.rsplit(',', 1)[1].strip() if ',' in line else ''
            cur = {'name': nm, 'cat': g.group(1) if g else ''}
        elif not line.startswith('#'):
            it = dict(cur or {'name': '', 'cat': ''})
            it['ou'] = line
            it['id'] = len(items) + 1
            items.append(it)
            cur = None
    return items


def _channel_list(d, timeout=25, force=False):
    """قائمة القنوات المباشرة لسيرفر (مع أسماء التصنيفات)، مخزّنة مؤقتاً 30 دقيقة."""
    typ = d.get('type') or 'xtream'
    key = hist_key(typ, d)
    now = time.time()
    with _CH_LOCK:
        c = _CH_CACHE.get(key)
    if c and not force and now - c[0] < _CH_TTL:
        return c[1]
    proxy = str(d.get('proxy') or '')
    op = _opener_for(proxy)
    if typ == 'stalker':
        res = stalker_channels(d.get('portal') or d.get('host'), d.get('mac') or d.get('username'), proxy, timeout)
        cats = res.get('cats') or {}
        items = [{'name': x.get('name', ''), 'cat': cats.get(str(x.get('cat')), ''), 'cmd': x.get('cmd', ''),
                  'id': x.get('id')} for x in res.get('items') or []]
        if not items and res.get('error'):
            raise RuntimeError(res['error'])
    elif typ == 'm3u':
        items = _parse_m3u_text(_fetch_text(d.get('url') or d.get('host'), op, timeout, 60_000_000))
    else:
        host = str(d.get('host') or '').rstrip('/')
        qs = urllib.parse.urlencode({'username': d.get('username', ''), 'password': d.get('password', '')})
        cats = _cats(host, qs, 'get_live_categories', timeout, op)
        st = get_streams(host, d.get('username', ''), d.get('password', ''), 'live', max(timeout, 30), op)
        if st.get('error') and not st.get('items'):
            raise RuntimeError(st['error'])
        items = [dict(x, cat=cats.get(str(x.get('cat')), '')) for x in st.get('items') or []]
    with _CH_LOCK:
        _CH_CACHE[key] = (now, items)
    return items


def _vod_list(d, kind, timeout=30, force=False):
    """قائمة الأفلام أو المسلسلات (Xtream) مع أسماء التصنيفات — تشارك ذاكرة القرص مع المشغّل."""
    host = str(d.get('host') or '').rstrip('/')
    op = _opener_for(str(d.get('proxy') or ''))
    k = 'streams|' + kind + '|' + hist_key('xtream', d) + '|' + _cur_ua()
    r = cached_list(k, lambda: get_streams(host, d.get('username', ''), d.get('password', ''), kind, timeout, op),
                    force, lambda x: bool(x.get('items')))
    if r.get('error') and not r.get('items'):
        raise RuntimeError(r['error'])
    qs = urllib.parse.urlencode({'username': d.get('username', ''), 'password': d.get('password', '')})
    cats = _cats(host, qs, 'get_vod_categories' if kind == 'vod' else 'get_series_categories', timeout, op)
    return [dict(x, cat=cats.get(str(x.get('cat')), '')) for x in r.get('items') or []]


def channel_search(d, terms, verify=False, timeout=25, force=False, kinds=('live',)):
    terms = [t for t in (_norm(x) for x in terms) if len(t) >= 2]
    out = {'count': 0, 'total': 0, 'matches': [], 'verified': None, 'error': '', 'by': {}}
    if not terms:
        out['error'] = 'اكتب كلمة بحث من حرفين على الأقل'
        return out
    typ = d.get('type') or 'xtream'
    kinds = [k for k in kinds if k in ('live', 'vod', 'series')] or ['live']
    if typ != 'xtream':
        kinds = ['live']                                 # الأفلام والمسلسلات متاحة في Xtream فقط
    hits, errs = [], []
    for kind in kinds:
        try:
            items = _channel_list(d, timeout, force) if kind == 'live' else _vod_list(d, kind, max(timeout, 30), force)
        except Exception as e:
            errs.append((str(e) if isinstance(e, RuntimeError) else _net_reason(e))[:150])
            continue
        out['total'] += len(items)
        n_k = 0
        for it in items:
            n, c = _norm(it.get('name')), _norm(it.get('cat'))
            if any(t in n or t in c for t in terms):
                hits.append(dict(it, kind=kind))
                n_k += 1
        out['by'][kind] = n_k
    if errs and not out['total']:
        out['error'] = 'تعذّر جلب المحتوى: ' + errs[0]
        return out
    out['count'] = len(hits)
    out['matches'] = [{k: v for k, v in h.items() if k in ('name', 'cat', 'id', 'ext', 'cmd', 'ou', 'icon', 'kind')}
                      for h in hits[:400]]
    vhits = [h for h in hits if h.get('kind') == 'live'] or [h for h in hits if h.get('kind') == 'vod']
    if verify and vhits:
        hits = vhits
        typ = d.get('type') or 'xtream'
        proxy = str(d.get('proxy') or '')
        op = _opener_for(proxy)
        tried = 0
        for h in hits[:3]:                              # حتى 3 قنوات، واحدة في كل مرة
            tried += 1
            try:
                if typ == 'stalker':
                    url = stalker_link(d.get('portal') or d.get('host'), d.get('mac') or d.get('username'),
                                       h.get('cmd', ''), proxy, 15)
                elif typ == 'm3u':
                    url = h.get('ou')
                else:
                    vk = h.get('kind') == 'vod'
                    url = _direct_url(str(d.get('host')).rstrip('/'), d.get('username', ''), d.get('password', ''),
                                      h.get('id'), (h.get('ext') or 'mp4') if vk else 'ts', 'vod' if vk else 'live')
                r = _probe_sample(url, op, 15)
            except Exception as e:
                r = {'ok': False, 'why': str(e)[:120]}
            r['name'] = str(h.get('name') or '')[:60]
            out['verified'] = r
            if r.get('ok'):
                break
            time.sleep(0.4)
        out['verified']['tried'] = tried
    return out


# ---------------- قنواتي: نفس القناة في كل السيرفرات ----------------
_CC = ('ar|ara|arab|arabic|uk|us|usa|ca|fr|eg|egy|ksa|sa|sau|ae|uae|qa|qat|kw|kwt|bh|om|iq|jo|lb|sy|ps|ly|tn|dz|ma|mar|sd|ye|tr|de|es|it|nl|be|pt|br|'
       'ch|at|gr|pl|ro|ru|in|pk|af|ir|alb|al|exyu|se|dk|no|fi|lat|la|mx|en|au|nz|id|th|vip|ott|sport|sports')
_CC_RE = re.compile(r'^\s*(?:[\[(|┃│]+\s*(?:%s)\s*[\])|┃│:\-]*|(?:%s)\s*(?:[|┃│:\]]|-(?=\s)|\s-\s))\s*' % (_CC, _CC), re.I)
_Q_TOK = re.compile(r'(?<![0-9a-z])(4k|8k|uhd|fhd|full\s*hd|hd|sd|lq|hq|hevc|h\.?26[45]|x26[45]|raw|50\s*fps|60\s*fps|fps|2160p?|1080[pi]?|720p?|576p?|480p?|'
                    r'vip|backup|bkp|multi|multi\s*audio|dolby|low|local)(?![0-9a-z])', re.I)


# أسماء مشهورة تُكتب بطرق كثيرة (بعد حذف المسافات والرموز). تُطابق في أول الاسم فقط، والأطول أولاً
_ALIAS = {k: v for v, ks in {
    'beinsport': 'بيانسبورتس بيانسبورت بيايناسبورت بينسبورتس بينسبورت بيناسبورت',
    'mbc': 'امبيسي اممبيسي',
    'aljazeera': 'الجزيره قناهالجزيره aljazeera aljazera aljazira aljazirah eljazeera jazeera',
    'alarabiya': 'العربيه قناهالعربيه alarabiya alarabiyah alarabia elarabiya',
    'alhadath': 'العربيهالحدث الحدث alarabiyaalhadath alhadath alhadas',
    'skynewsarabia': 'سكاينيوزعربيه سكاينيوز skynewsarabia skynewsarabic',
    'alkass': 'الكاس الكاسس alkass alkas alcass',
    'ssc': 'اساسسي',
    'ontimesport': 'اونتايمسبورتس اونتايمسبورت تايمسبورت',
    'nilesport': 'نايلسبورت النيلللرياضه',
    'abudhabi': 'ابوظبي ابوضبي abudhabi abudabi abudhaby',
    'abudhabisport': 'adsport',
    'dubai': 'دبي', 'sharjah': 'الشارقه الشارقة alsharjah',
    'saudisport': 'ksasport السعوديهالرياضيه الرياضيهالسعوديه',
    'saudi': 'السعوديه', 'quran': 'القرانالكريم القران قرانكريم alqurankareem alquran qurankareem quraan',
    'sunnah': 'السنهالنبويه السنه alsunnah alsunna sunnah sunna',
    'rotana': 'روتانا', 'spacetoon': 'سبيستون سبيسطون spacetoons',
    'toyoraljanah': 'طيورالجنه toyoraljanah toyoraljannah toyoraljana toyouraljannah toyouraljanah',
    'karameesh': 'كراميش karamesh', 'majid': 'ماجد',
    'natgeo': 'ناشونالجيوغرافيك ناشيونالجيوغرافيك ناتجيو nationalgeographic',
    'alnahar': 'النهار elnahar', 'alhayat': 'الحياه elhayat elhayah alhayah',
    'sadaelbalad': 'صديالبلد sadaalbalad', 'almehwar': 'المحور elmehwar almehwer elmehwer',
    'cbc': 'سيبيسي', 'dmc': 'ديامسي', 'alahly': 'الاهلي alahli elahly', 'zamalek': 'الزمالك',
    'asharq': 'الشرق alsharq', 'almayadeen': 'الميادين', 'aljadeed': 'الجديد', 'almajd': 'المجد',
    'iqraa': 'اقرا iqra', 'alresalah': 'الرساله alresala', 'thmanyah': 'ثمانيه thamaniya thamanya', 'aliraqiya': 'العراقيه aliraqia',
}.items() for k in ks.split()}
_ALIAS_RE = re.compile('^(?:%s)' % '|'.join(sorted(map(re.escape, _ALIAS), key=len, reverse=True)))
_ARW = {'الرياضيه': 'sport', 'سبورتس': 'sport', 'سبورت': 'sport', 'ماكس': 'max', 'بريميوم': 'premium', 'دراما': 'drama', 'اكشن': 'action',
        'بوليوود': 'bollywood', 'سينما': 'cinema', 'كلاسيك': 'classic', 'كوميدي': 'comedy', 'كليب': 'clip', 'خليجيه': 'khalijia', 'الخليجيه': 'khalijia',
        'العراق': 'iraq', 'مصر': 'masr', 'فور': '4', 'اخبار': 'news', 'نيوز': 'news', 'مباشر': 'mubasher', 'الوثائقيه': 'documentary', 'الوثائقي': 'documentary'}
_ARW_RE = re.compile('|'.join(sorted(_ARW, key=len, reverse=True)))
_NUMW = {'one': '1', 'two': '2', 'three': '3', 'four': '4', 'five': '5', 'six': '6', 'seven': '7', 'eight': '8', 'nine': '9', 'ten': '10'}
_LEAD_CC = re.compile(r'^\W*(?:ar|ara|uk|usa|eg|egy|fr|tr|kw|qa)\s+(?=\S*[a-zء-ي])', re.I)     # دولة بلا فاصل: «AR beIN Sports 1»
_AR_BRAND = re.compile(r'^(?:bein|aljazeera|alkass|ssc|mbc|osn|rotana|spacetoon|abudhabi|dubai|alarabiya|natgeo)')
_AR_TAG = re.compile(r'(?<![a-zء-ي0-9])(?:ar|ara|arab|arabic|عربي|بالعربي)(?![a-zء-ي0-9])')


# قنوات لها نسخ بلغات مختلفة: «FR| beIN Sports 1» ليست beIN 1 العربية. النسخة الأصلية بلا لاحقة
_REGION = {'fr': 'fr', 'france': 'fr', 'french': 'fr', 'francais': 'fr', 'tr': 'tr', 'turkey': 'tr', 'turkish': 'tr', 'turkiye': 'tr', 'turk': 'tr',
           'us': 'us', 'usa': 'us', 'es': 'es', 'spain': 'es', 'spanish': 'es', 'au': 'au', 'australia': 'au', 'id': 'id', 'indonesia': 'id',
           'th': 'th', 'thailand': 'th', 'de': 'de', 'germany': 'de', 'german': 'de', 'it': 'it', 'italy': 'it', 'italian': 'it',
           'uk': 'uk', 'nz': 'nz', 'ca': 'ca', 'canada': 'ca', 'en': 'en', 'english': 'en', 'فرنسا': 'fr', 'تركيا': 'tr'}
_MULTI = (('beinsport', ''), ('skysport', 'uk'))            # (العلامة، المنطقة الأصلية)


def _region(text):
    for w in re.findall(r'[a-zء-ي]+', str(text or '').lower()):
        if w in ('ar', 'ara', 'arab', 'arabic', 'عربي', 'العربيه', 'qa', 'ksa'):
            return ''
        if w in _REGION:
            return _REGION[w]
    return ''


def _chan_core(t):
    """من اسم بلا دولة ولا جودة إلى مفتاح موحّد."""
    t = re.sub(r'[a-z]+', lambda m: _NUMW.get(m.group(), m.group()), t)
    k = _norm(re.sub(r'(?<!\d)0+(?=[1-9])', '', t))                       # 01 -> 1
    k = re.sub(r'^قناه(?=..)', '', k)
    k = re.sub(r'(?<=[a-z])sports(?=\d|$|[a-z])', 'sport', k)
    k = _ALIAS_RE.sub(lambda m: _ALIAS[m.group()], k, count=1)
    if re.search('[ء-ي]', k):
        k = _ARW_RE.sub(lambda m: _ARW[m.group()], k)
    k = re.sub(r'^bein(?=\d|max|xtra|extra|news|premium|afc|nba|global|english|french)', 'beinsport', k)   # BEIN 1 = beIN Sports 1
    return re.sub(r'(?<=....)(?:tv|channel)$', '', k)


def chan_key(name, cat=''):
    """(مفتاح القناة، الجودة): «|AR| beIN Sports 1 FHD» و«BEIN 01» و«بي ان سبورت ١» قناة واحدة."""
    t = unicodedata.normalize('NFKC', str(name or '')).lower()
    t = t.translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹', '01234567890123456789'))
    toks = {re.sub(r'\s+', '', m.group(1)) for m in _Q_TOK.finditer(t)}
    q = ('hevc' if toks & {'hevc', 'h265', 'h.265', 'x265'} else 'raw' if 'raw' in toks else '4k' if toks & {'4k', '8k', 'uhd', '2160', '2160p'} else
         'fhd' if toks & {'fhd', 'fullhd', '1080', '1080p', '1080i'} else 'hd' if toks & {'hd', '720', '720p'} else
         'sd' if toks & {'sd', 'lq', 'low', '576', '576p', '480', '480p'} else '')
    full = t
    for _ in range(2):
        m = _CC_RE.match(t)
        if not m or not _norm(t[m.end():]):
            break
        t = t[m.end():]
    u = _Q_TOK.sub(' ', t)
    if not _norm(u):
        u = t
    m = _LEAD_CC.match(u)
    if m and len(_norm(u[m.end():])) >= 4:
        u = u[m.end():]
    k = _chan_core(u)
    if _AR_BRAND.match(k):                                 # «beIN Sports 1 Arabic» = الأصل، أما «BBC Arabic» فقناة أخرى
        v = _AR_TAG.sub(' ', u)
        if v != u and len(_norm(v)) >= 3:
            k = _chan_core(v)
    for brand, home in _MULTI:
        if k.startswith(brand):
            for w in ('english', 'french', 'turkish', 'spanish', 'france', 'turkey', 'usa', 'en', 'fr', 'tr', 'us', 'es'):   # المنطقة مكتوبة في آخر الاسم
                if re.search(r'\d' + w + '$', k):
                    k = k[:-len(w)]
                    break
            has = re.search(r'(?<![a-z])(?:%s|ar|ara|arab|arabic|qa|ksa)(?![a-z])' % '|'.join(x for x in _REGION if x.isascii()), full)
            g = _region(full) if has else _region(cat if re.search('[a-zء-ي]', str(cat or '').lower()) else '')
            k += '' if g == home else g and '~' + g
            break
    return k or _norm(t), q


_CH_FIELDS = ('name', 'id', 'ext', 'cmd', 'ou', 'icon', 'cat')


def _ch_out(it, **kw):
    return dict({k: v for k, v in it.items() if k in _CH_FIELDS and v not in (None, '')}, **kw)


def find_channels(d, names, timeout=25, force=False, alts=None, keys=None):
    """يبحث عن قنوات محددة في سيرفر واحد (تطابق اسم كامل بعد توحيد الكتابة، لا بحث جزئي).
    alts: مفاتيح أسماء أخرى ربطها المستخدم بالقناة بنفسه، keys: مفتاح القناة المحفوظ."""
    items, by = _channel_list(d, timeout, force), {}
    for it in items:
        k, q = chan_key(it.get('name'), it.get('cat'))
        if k:
            by.setdefault(k, []).append((q, it))
    rank = {'fhd': 0, 'hd': 1, '': 2, '4k': 3, 'sd': 4, 'raw': 5, 'hevc': 6}
    out, alts, own = {}, alts if isinstance(alts, dict) else {}, keys if isinstance(keys, dict) else {}
    for n in names:
        ks = list(dict.fromkeys([str(own.get(n) or '') or chan_key(n)[0]] + [str(a)[:200] for a in (alts.get(n) or [])[:40]]))
        got = sorted(((q, it, k) for k in ks for q, it in by.get(k) or []), key=lambda x: rank.get(x[0], 9))[:6]
        out[n] = [_ch_out(it, q=q, key=k) for q, it, k in got]
    return out


def near_channels(d, have, text='', timeout=25, limit=12):
    """أسماء قريبة من القناة في سيرفر واحد، ليختار المستخدم منها ما هو القناة نفسها."""
    items = _channel_list(d, timeout, False)
    have = {str(k) for k in have}
    words = [w for w in (_norm(x) for x in str(text or '').split()) if w]
    bases = [chan_key(text)[0]] if words else sorted(have)
    tri = {b[i:i + 2] for b in bases for i in range(len(b) - 1)}
    digs = {tuple(re.findall(r'\d+', b)) for b in bases}
    rows, seen = [], set()
    for it in items:
        k, q = chan_key(it.get('name'), it.get('cat'))
        if not k or k in have:
            continue
        hit = bool(words) and all(w in _norm(it.get('name')) for w in words)
        if not hit:
            if tuple(re.findall(r'\d+', k)) not in digs:          # beIN 1 ليست beIN 2
                continue
            if sum(x in k for x in tri) * 2 < len(tri):
                continue
        rows.append((k, q, it, hit))
    out = []
    for k, q, it, hit in rows[:4000]:
        sc = 1.0 if hit else max(difflib.SequenceMatcher(None, b, k).ratio() for b in bases)
        if sc >= 0.55:
            out.append((sc, k, q, it))
    out.sort(key=lambda x: -x[0])
    keys = []
    for sc, k, q, it in out:
        if k not in seen and len(seen) >= limit:
            continue
        seen.add(k)
        if sum(x['key'] == k for x in keys) < 4:
            keys.append(_ch_out(it, q=q, key=k, score=round(sc, 2)))
    return keys


# ---------------- رمز QR (لنقل بيانات السيرفر إلى الجوال) ----------------
def qr_matrix(text):
    """يرمّز نصاً إلى QR (وضع البايت، تصحيح خطأ L/M، حتى الإصدار 20). يعيد مصفوفة صفوف من 0/1."""
    data = text.encode('utf-8')
    # لكل إصدار: (رموز التصحيح للكتلة، عدد الكتل) لمستوى M ثم L
    M = [(10, 1), (16, 1), (26, 1), (18, 2), (24, 2), (16, 4), (18, 4), (22, 4), (22, 5), (26, 5), (30, 5), (22, 8), (22, 9), (24, 9), (24, 10),
         (28, 10), (28, 11), (26, 13), (26, 14), (26, 16), (26, 17), (28, 17), (28, 18), (28, 20), (28, 21)]
    L = [(7, 1), (10, 1), (15, 1), (20, 1), (26, 1), (18, 2), (20, 2), (24, 2), (30, 2), (18, 4), (20, 4), (24, 4), (26, 4), (30, 4), (22, 6),
         (24, 6), (28, 6), (30, 6), (28, 7), (28, 8), (28, 8), (28, 9), (30, 9), (30, 10), (26, 12)]

    def raw_bits(v):
        r = (16 * v + 128) * v + 64
        if v >= 2:
            a = v // 7 + 2
            r -= (25 * a - 10) * a - 55
            if v >= 7:
                r -= 36
        return r
    for lvl, tab in ((0, M), (1, L)):                       # 0=M  1=L (بتات المستوى في الصيغة)
        pick = next((v for v in range(1, 21) if len(data) + (2 if v < 10 else 3) <= raw_bits(v) // 8 - tab[v - 1][0] * tab[v - 1][1]
                     and (v < 10 or 4 + 16 + len(data) * 8 <= (raw_bits(v) // 8 - tab[v - 1][0] * tab[v - 1][1]) * 8)), None)
        if pick:
            break
    if not pick:
        raise ValueError('النص أطول من سعة الرمز')
    v, (ecl, nblk) = pick, tab[pick - 1]
    total = raw_bits(v) // 8
    cap = total - ecl * nblk
    bits = '0100' + format(len(data), '08b' if v < 10 else '016b') + ''.join(format(b, '08b') for b in data)
    bits += '0' * min(4, cap * 8 - len(bits))
    bits += '0' * (-len(bits) % 8)
    cw = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    cw += [0xEC if i % 2 == 0 else 0x11 for i in range(cap - len(cw))]

    def mul(x, y):
        z = 0
        for i in range(7, -1, -1):
            z = (z << 1) ^ ((z >> 7) * 0x11D)
            z ^= ((y >> i) & 1) * x
        return z
    gen, root = [0] * (ecl - 1) + [1], 1
    for _ in range(ecl):
        for j in range(ecl):
            gen[j] = mul(gen[j], root) ^ (gen[j + 1] if j + 1 < ecl else 0)
        root = mul(root, 2)
    short, blocks, k = nblk - total % nblk, [], 0
    for i in range(nblk):
        dat = cw[k:k + total // nblk - ecl + (0 if i < short else 1)]
        k += len(dat)
        rem = [0] * ecl
        for b in dat:
            f = b ^ rem.pop(0)
            rem.append(0)
            rem = [r ^ mul(g, f) for r, g in zip(rem, gen)]
        blocks.append((dat, rem))
    out = [b[0][i] for i in range(max(len(b[0]) for b in blocks)) for b in blocks if i < len(b[0])]
    out += [b[1][i] for i in range(ecl) for b in blocks]
    n = v * 4 + 17
    m, fn = [[0] * n for _ in range(n)], [[False] * n for _ in range(n)]

    def put(x, y, d):
        m[y][x], fn[y][x] = int(d), True
    for i in range(n):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                if 0 <= cx + dx < n and 0 <= cy + dy < n:
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    if v > 1:
        a = v // 7 + 2
        step = (v * 8 + a * 3 + 5) // (a * 4 - 4) * 2
        pos = [6] + [n - 7 - i * step for i in range(a - 1)][::-1]
        for i, px in enumerate(pos):
            for j, py in enumerate(pos):
                if (i, j) not in ((0, 0), (0, a - 1), (a - 1, 0)):
                    for dy in range(-2, 3):
                        for dx in range(-2, 3):
                            put(px + dx, py + dy, max(abs(dx), abs(dy)) != 1)

    def fmt(mask):
        d = lvl << 3 | mask
        r = d
        for _ in range(10):
            r = (r << 1) ^ ((r >> 9) * 0x537)
        b = (d << 10 | r) ^ 0x5412

        def g(i):
            return b >> i & 1
        for i in range(6):
            put(8, i, g(i))
        put(8, 7, g(6))
        put(8, 8, g(7))
        put(7, 8, g(8))
        for i in range(9, 15):
            put(14 - i, 8, g(i))
        for i in range(8):
            put(n - 1 - i, 8, g(i))
        for i in range(8, 15):
            put(8, n - 15 + i, g(i))
        put(8, n - 8, 1)
    fmt(0)
    if v >= 7:
        r = v
        for _ in range(12):
            r = (r << 1) ^ ((r >> 11) * 0x1F25)
        b = v << 12 | r
        for i in range(18):
            x, y = n - 11 + i % 3, i // 3
            put(x, y, b >> i & 1)
            put(y, x, b >> i & 1)
    i, right = 0, n - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(n):
            for j in range(2):
                x = right - j
                y = n - 1 - vert if (right + 1) & 2 == 0 else vert
                if not fn[y][x] and i < len(out) * 8:
                    m[y][x] = out[i >> 3] >> (7 - (i & 7)) & 1
                    i += 1
        right -= 2
    masks = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0, lambda x, y: (x + y) % 3 == 0,
             lambda x, y: (x // 3 + y // 2) % 2 == 0, lambda x, y: x * y % 2 + x * y % 3 == 0,
             lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0, lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0]
    best = None
    for k, f in enumerate(masks):
        t = [[m[y][x] ^ (not fn[y][x] and f(x, y)) for x in range(n)] for y in range(n)]
        lines = [''.join(map(str, r)) for r in t] + [''.join(map(str, c)) for c in zip(*t)]
        p = 0
        for ln in lines:
            p += sum(len(x.group()) - 2 for x in re.finditer(r'0{5,}|1{5,}', ln))
            p += 40 * len(re.findall(r'(?=00001011101|10111010000)', ln))
        p += 3 * sum(t[y][x] == t[y][x + 1] == t[y + 1][x] == t[y + 1][x + 1] for y in range(n - 1) for x in range(n - 1))
        p += 10 * int(abs(sum(map(sum, t)) * 20 - n * n * 10) / (n * n))
        if best is None or p < best[0]:
            best = (p, k)
    f = masks[best[1]]
    for y in range(n):
        for x in range(n):
            if not fn[y][x]:
                m[y][x] ^= int(f(x, y))
    fmt(best[1])
    return m


# ---------------- كشف المحتوى المخصص للكبار ----------------
_ADULT_RE = re.compile(
    r'(xxx|\badults?\b|\b18\s*\+|\+\s*18\b|\bporn|\bsex\b|\bsexy\b|erotic|playboy|brazzers|hustler|penthouse|'
    r'redlight|red\s*light|\bhot\s*club\b|\bxx\b|\bnsfw\b|للكبار|كبار\s*فقط|سكس|اباحي|إباحي|\+١٨|١٨\+)', re.I)

_ADULT_NOT = re.compile(r'(adult\s*swim|young\s+adults?|sex\s+and\s+the\s+city|sex\s+education|sex\s*/\s*life|sex\s+lives)', re.I)


def adult_scan(d, timeout=20):
    """يفحص أسماء التصنيفات (وأسماء القنوات في M3U وستالكر) بحثاً عن محتوى للكبار."""
    typ = d.get('type') or 'xtream'
    out = {'adult': False, 'hits': [], 'error': ''}
    names = []
    try:
        if typ == 'xtream':
            host = str(d.get('host') or '').rstrip('/')
            qs = urllib.parse.urlencode({'username': d.get('username', ''), 'password': d.get('password', '')})
            op = _opener_for(str(d.get('proxy') or ''))
            for act, lbl in (('get_live_categories', 'قنوات'), ('get_vod_categories', 'أفلام'),
                             ('get_series_categories', 'مسلسلات')):
                names += [(lbl, n) for n in _cats(host, qs, act, timeout, op).values()]
        else:
            items = _channel_list(d, timeout)
            cats = sorted({str(x.get('cat') or '') for x in items if x.get('cat')})
            names += [('تصنيف', c) for c in cats]
            names += [('قناة', str(x.get('name') or '')) for x in items]
    except Exception as e:
        out['error'] = str(e)[:150]
        return out
    seen = set()
    for lbl, n in names:
        if n and _ADULT_RE.search(_ADULT_NOT.sub(' ', n)) and n not in seen:
            seen.add(n)
            out['hits'].append(f'{lbl}: {n}'[:80])
    out['adult'] = bool(out['hits'])
    out['hits'] = out['hits'][:30]
    return out


# ---------------- اكتشاف هوية المشغّل المناسبة للسيرفر ----------------
UA_PRESETS = [
    ('VLC', 'VLC/3.0.20 LibVLC/3.0.20'),
    ('IPTV Smarters Pro', 'IPTVSmartersPro'),
    ('TiviMate', 'TiviMate/4.7.0 (Android 11)'),
    ('OTT Navigator', 'OTT Navigator/1.6.9.4 (Linux;Android 11)'),
    ('Kodi', 'Kodi/20.2 (Windows NT 10.0; Win64; x64) App_Bitness/64 Version/20.2'),
    ('MAG', 'Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) MAG200 stbapp ver: 2 rev: 250 Safari/533.3'),
    ('okhttp', 'okhttp/4.9.0'),
    ('Chrome', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'),
]


def ua_detect(d, timeout=10, stream=True):
    """يجرّب كل هوية على السيرفر: هل يقبل الحساب؟ وهل يبث فعلاً؟ ويقترح الأنسب."""
    typ = d.get('type') or 'xtream'
    proxy = str(d.get('proxy') or '')
    op = _opener_for(proxy)
    res = []
    sid = None
    host = str(d.get('host') or '').rstrip('/')
    qs = urllib.parse.urlencode({'username': d.get('username', ''), 'password': d.get('password', '')})
    for name, ua in UA_PRESETS:
        row = {'name': name, 'ua': ua, 'api': False, 'stream': None, 'why': ''}
        _TL.ua = ua
        try:
            if typ == 'stalker':
                _st_token(d.get('portal') or d.get('host'), str(d.get('mac') or d.get('username') or '').upper(),
                          proxy, timeout, force=True)
                row['api'] = True
            elif typ == 'm3u':
                _, b, _ = _get(d.get('url') or d.get('host'), timeout, 65536, op, ua)
                row['api'] = b'#EXT' in b[:2000] or b'http' in b[:4000]
                if not row['api']:
                    row['why'] = 'الرد ليس قائمة M3U'
            else:
                _, b, _ = _get(f'{host}/player_api.php?{qs}', timeout, 2_000_000, op, ua)
                j = json.loads(b.decode('utf-8', 'replace') or 'null')
                ui = j.get('user_info') if isinstance(j, dict) else None
                row['api'] = isinstance(ui, dict) and str(ui.get('auth', 1)) != '0'
                if not row['api']:
                    row['why'] = 'رفض الحساب'
                elif stream:
                    if sid is None:
                        try:
                            arr = _xt(host, qs, 'get_live_streams', max(timeout, 20), 60_000_000, op)
                            sid = next((c.get('stream_id') for c in arr if isinstance(c, dict) and c.get('stream_id')), '') \
                                if isinstance(arr, list) else ''
                        except Exception:
                            sid = ''
                    if sid:
                        pr = _probe_sample(_direct_url(host, d.get('username', ''), d.get('password', ''), sid, 'ts', 'live'),
                                           op, min(timeout, 12), read_secs=2.0, max_bytes=200_000)
                        row['stream'] = bool(pr.get('ok'))
                        if not pr.get('ok'):
                            row['why'] = pr.get('why') or 'لا يبث'
                        time.sleep(0.4)
        except urllib.error.HTTPError as e:
            row['why'] = _http_reason(e.code)
        except Exception as e:
            row['why'] = (str(e) if isinstance(e, RuntimeError) else _net_reason(e))[:100]
        finally:
            _TL.ua = ''
        res.append(row)
    best = next((r for r in res if r['api'] and r['stream']), None) or next((r for r in res if r['api']), None)
    default_ok = bool(res and res[0]['api'] and res[0]['stream'] is not False)
    return {'results': res, 'best': best['ua'] if best else '', 'best_name': best['name'] if best else '',
            'default_ok': default_ok}



def stalker_channels(portal, mac, proxy='', timeout=20):
    out = {'cats': {}, 'items': [], 'error': ''}
    mac = mac.strip().upper()
    try:
        tok = _st_token(portal, mac, proxy, timeout)
        try:
            g = _st_req(portal, mac, 'type=itv&action=get_genres&JsHttpRequest=1-xml', tok, timeout, proxy)
            for x in ((g.get('js') if isinstance(g, dict) else None) or []):
                if isinstance(x, dict) and x.get('id') is not None:
                    out['cats'][str(x.get('id'))] = x.get('title') or x.get('name') or ''
        except Exception:
            pass
        lst = []
        try:
            j = _st_req(portal, mac, 'type=itv&action=get_all_channels&JsHttpRequest=1-xml', tok, max(timeout, 40), proxy)
            js = (j.get('js') if isinstance(j, dict) else None)
            lst = (js.get('data') if isinstance(js, dict) else js) or []
        except Exception:
            lst = []
        if not lst:
            for p in range(1, 31):
                jj = _st_req(portal, mac, 'type=itv&action=get_ordered_list&genre=*&force_ch_link_check=&fav=0'
                             f'&sortby=number&hd=0&p={p}&JsHttpRequest=1-xml', tok, timeout, proxy)
                dd = (jj.get('js') if isinstance(jj, dict) else None) or {}
                chunk = dd.get('data') or [] if isinstance(dd, dict) else []
                if not chunk:
                    break
                lst += chunk
                tot = _int(dd.get('total_items')) or 0
                if tot and len(lst) >= tot:
                    break
        for c in lst:
            if isinstance(c, dict) and c.get('cmd'):
                out['items'].append({'id': c.get('id') or c.get('cmd'), 'name': str(c.get('name') or ''),
                                     'cat': str(c.get('tv_genre_id', '')), 'cmd': c.get('cmd')})
        if not out['items']:
            out['error'] = 'لم تُرجع البوابة أي قنوات'
    except Exception as e:
        out['error'] = str(e) if isinstance(e, RuntimeError) else _net_reason(e)
    return out


def stalker_link(portal, mac, cmd, proxy='', timeout=15):
    mac = mac.strip().upper()
    qs = ('type=itv&action=create_link&cmd=' + urllib.parse.quote(cmd, safe='') +
          '&series=&forced_storage=undefined&disable_ad=0&download=0&JsHttpRequest=1-xml')
    for force in (False, True):
        tok = _st_token(portal, mac, proxy, timeout, force=force)
        j = _st_req(portal, mac, qs, tok, timeout, proxy)
        c = ((j.get('js') if isinstance(j, dict) else None) or {}).get('cmd') or ''
        m = re.search(r'(https?://\S+)', str(c))
        if m:
            return m.group(1)
    raise RuntimeError('تعذّر الحصول على رابط البث من البوابة')


# ---------------- ffmpeg والمشغّلات الخارجية ----------------
def _bundle_dirs():
    """المجلدات التي قد يوجد فيها ffmpeg المدمج: بجانب البرنامج، داخل حزمة ماك، أو مجلد الاستخراج."""
    ds = []
    if getattr(sys, 'frozen', False):
        ed = os.path.dirname(os.path.abspath(sys.executable))
        ds += [ed, os.path.join(ed, 'ffmpeg'), os.path.join(ed, '..', 'Frameworks'), os.path.join(ed, '..', 'Resources'),
               os.path.join(ed, '..', 'Frameworks', 'ffmpeg'), os.path.join(ed, '..', 'Resources', 'ffmpeg')]
        mp = getattr(sys, '_MEIPASS', '')
        if mp:
            ds += [mp, os.path.join(mp, 'ffmpeg')]
    else:
        ds.append(os.path.dirname(os.path.abspath(__file__)))
    ds.append(os.path.join(_DATA_DIR, 'bin'))
    return ds


def _find_tool(name, custom=''):
    if custom and os.path.exists(custom):
        d = os.path.dirname(custom)
        cand = os.path.join(d, name + ('.exe' if sys.platform.startswith('win') else ''))
        if os.path.basename(custom).lower().startswith(name):
            return custom
        if os.path.exists(cand):
            return cand
    exe = name + ('.exe' if sys.platform.startswith('win') else '')
    for d in _bundle_dirs():                           # النسخة المدمجة مع البرنامج أولاً
        c = os.path.join(d, exe)
        if os.path.isfile(c):
            return c
    p = shutil.which(name)
    if p:
        return p
    extra = []
    if sys.platform == 'darwin':
        extra = ['/opt/homebrew/bin/' + name, '/usr/local/bin/' + name]
    elif sys.platform.startswith('win'):
        for pf in (os.environ.get('ProgramFiles', r'C:\Program Files'), os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'),
                   r'C:\ffmpeg\bin'):
            extra.append(os.path.join(pf, 'ffmpeg', 'bin', name + '.exe'))
            extra.append(os.path.join(pf, name + '.exe'))
    else:
        extra = ['/usr/local/bin/' + name, '/snap/bin/' + name]
    return next((c for c in extra if os.path.exists(c)), '')


def find_ffmpeg():
    return _find_tool('ffmpeg', get_settings().get('ffmpeg_path') or '')


_GPU_ARGS = {
    'h264_videotoolbox': ['-c:v', 'h264_videotoolbox', '-realtime', '1', '-b:v', '4M', '-g', '60'],
    'h264_nvenc': ['-c:v', 'h264_nvenc', '-preset', 'p4', '-b:v', '4M', '-g', '60', '-bf', '0'],
    'h264_qsv': ['-c:v', 'h264_qsv', '-preset', 'veryfast', '-b:v', '4M', '-g', '60', '-bf', '0'],
    'h264_amf': ['-c:v', 'h264_amf', '-quality', 'speed', '-b:v', '4M', '-g', '60'],
}
_GPU = {'ff': None, 'enc': ''}
_GPU_LOCK = threading.Lock()


def gpu_encoder():
    """أول مرمّز بكرت الشاشة يعمل فعلاً على هذا الجهاز (يُجرَّب مرة واحدة على ثانية فيديو)، أو نص فارغ."""
    ff = find_ffmpeg()
    if not ff:
        return ''
    with _GPU_LOCK:
        if _GPU['ff'] == ff:
            return _GPU['enc']
        order = (['h264_videotoolbox'] if sys.platform == 'darwin' else ['h264_nvenc', 'h264_qsv', 'h264_amf'])
        kw = {'creationflags': 0x08000000} if os.name == 'nt' else {}
        found = ''
        for e in order:
            try:
                p = subprocess.run([ff, '-hide_banner', '-loglevel', 'error', '-nostdin', '-f', 'lavfi', '-i', 'color=c=gray:s=1280x720:r=25:d=1',
                                    '-vf', 'format=yuv420p', *_GPU_ARGS[e], '-f', 'mpegts', 'pipe:1'], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, **kw)
                if p.returncode == 0 and len(p.stdout) > 2000:
                    found = e
                    break
            except Exception:
                pass
        _GPU.update(ff=ff, enc=found)
        log_event('ffmpeg', 'تسريع كرت الشاشة: ' + (found or 'غير متاح'))
        return found


def find_ffprobe():
    return _find_tool('ffprobe', get_settings().get('ffmpeg_path') or '')


def _player_candidates():
    """مسارات المشغّلات المعروفة حسب النظام."""
    c = {'vlc': [], 'mpv': [], 'iina': [], 'potplayer': []}
    if sys.platform.startswith('win'):
        pf = os.environ.get('ProgramFiles', r'C:\Program Files')
        pf86 = os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')
        c['vlc'] = [pf + r'\VideoLAN\VLC\vlc.exe', pf86 + r'\VideoLAN\VLC\vlc.exe']
        c['mpv'] = [pf + r'\mpv\mpv.exe', r'C:\mpv\mpv.exe']
        c['potplayer'] = [pf + r'\DAUM\PotPlayer\PotPlayerMini64.exe', pf86 + r'\DAUM\PotPlayer\PotPlayerMini.exe']
    elif sys.platform == 'darwin':
        c['vlc'] = ['/Applications/VLC.app/Contents/MacOS/VLC']
        c['mpv'] = ['/opt/homebrew/bin/mpv', '/usr/local/bin/mpv', '/Applications/mpv.app/Contents/MacOS/mpv']
        c['iina'] = ['/Applications/IINA.app/Contents/MacOS/IINA']
    return c


def find_player(name):
    p = shutil.which(name if name != 'potplayer' else 'PotPlayerMini64')
    if p:
        return p
    return next((x for x in _player_candidates().get(name, []) if os.path.exists(x)), '')


def get_caps():
    return {'ffmpeg': find_ffmpeg(), 'ffprobe': find_ffprobe(), 'vlc': find_player('vlc'), 'mpv': find_player('mpv'),
            'iina': find_player('iina') if sys.platform == 'darwin' else '',
            'potplayer': find_player('potplayer') if sys.platform.startswith('win') else '',
            'data_dir': _DATA_DIR, 'version': VERSION, 'platform': sys.platform, 'gpu': _GPU['enc'] if _GPU['ff'] else None,
            'lock': os.path.exists(_LOCK_PATH)}


def launch_external(url, player='auto', custom=''):
    """يشغّل الرابط في المشغّل المفضّل، وإلا VLC، وإلا المشغّل الافتراضي عبر ملف تشغيل مؤقت."""
    exe = ''
    name = player
    if player == 'custom' and custom and os.path.exists(custom):
        exe = custom
    elif player in ('vlc', 'mpv', 'iina', 'potplayer'):
        exe = find_player(player)
    if not exe:
        for n in ('vlc', 'mpv', 'iina', 'potplayer'):
            if player not in ('auto', n) and exe:
                break
            if player == 'auto' and n != 'vlc':
                continue
            exe = find_player(n)
            if exe:
                name = n
                break
    if exe:
        subprocess.Popen([exe, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return name if name in ('vlc', 'mpv', 'iina', 'potplayer') else 'custom'
    f = tempfile.NamedTemporaryFile('w', suffix='.m3u', delete=False, encoding='utf-8')
    f.write('#EXTM3U\n' + url + '\n')
    f.close()
    if sys.platform.startswith('win'):
        os.startfile(f.name)  # noqa
    elif sys.platform == 'darwin':
        subprocess.Popen(['open', f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.Popen(['xdg-open', f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return 'default'


def _probe_with_ffmpeg(local_url):
    ff = find_ffmpeg()
    if not ff:
        return {'ok': False, 'reason': 'ffmpeg غير موجود'}
    try:
        p = subprocess.run([ff, '-hide_banner', '-analyzeduration', '3000000', '-probesize', '3000000', '-i', local_url],
                           capture_output=True, timeout=25)
        txt = p.stderr.decode('utf-8', 'replace')
        out = {'ok': True, 'video': '', 'audio': '', 'w': None, 'h': None}
        mv = re.search(r'Stream #.*?Video:\s*([a-z0-9_]+).*?(\d{2,5})x(\d{2,5})', txt)
        ma = re.search(r'Stream #.*?Audio:\s*([a-z0-9_]+)', txt)
        if mv:
            out['video'], out['w'], out['h'] = mv.group(1), int(mv.group(2)), int(mv.group(3))
        if ma:
            out['audio'] = ma.group(1)
        if not out['video'] and not out['audio']:
            return {'ok': False, 'reason': 'تعذّر قراءة البث'}
        return out
    except Exception as e:
        return {'ok': False, 'reason': str(e)[:120]}


def probe_codec(local_url):
    ff = find_ffprobe()
    if not ff:
        return _probe_with_ffmpeg(local_url)
    try:
        p = subprocess.run([ff, '-v', 'error', '-analyzeduration', '4000000', '-probesize', '4000000',
                            '-show_entries', 'stream=codec_type,codec_name,width,height', '-of', 'json', local_url],
                           capture_output=True, timeout=25)
        j = json.loads(p.stdout.decode('utf-8', 'replace') or '{}')
        out = {'ok': True, 'video': '', 'audio': '', 'w': None, 'h': None}
        for s_ in j.get('streams', []):
            if s_.get('codec_type') == 'video' and not out['video']:
                out['video'], out['w'], out['h'] = s_.get('codec_name', ''), s_.get('width'), s_.get('height')
            elif s_.get('codec_type') == 'audio' and not out['audio']:
                out['audio'] = s_.get('codec_name', '')
        if not out['video'] and not out['audio']:
            out = {'ok': False, 'reason': 'تعذّر قراءة البث'}
        return out
    except Exception as e:
        return {'ok': False, 'reason': str(e)[:120]}


# ---------------- التحقق من التحديثات ----------------
def _vtuple(v):
    return tuple(int(x) for x in re.findall(r'\d+', str(v))[:4])


_REPO = 'mhassoun500/iptv-checker-builds'
_UPD = {'stage': 'idle', 'pct': 0, 'msg': '', 'error': ''}
_UPD_INFO = {}


def update_check():
    try:
        txt = _fetch_text(f'https://api.github.com/repos/{_REPO}/releases/latest',
                          _secure_opener(), timeout=6, limit=400_000)
        j = json.loads(txt)
        tag = str(j.get('tag_name') or '')
        if tag and _vtuple(tag) > _vtuple(VERSION):
            assets = {a.get('name'): a.get('browser_download_url') for a in j.get('assets') or [] if a.get('name')}
            _UPD_INFO.clear()
            _UPD_INFO.update(tag=tag, assets=assets)
            kind, _ = _update_target(assets)
            return {'newer': True, 'version': tag.lstrip('v'), 'url': j.get('html_url') or '',
                    'auto': bool(kind and 'SHA256SUMS.txt' in assets), 'notes': str(j.get('body') or '')[:1500]}
    except Exception as e:
        log_event('error', f'update check: {e}')
        return {'newer': False, 'error': _CERT_MSG if _is_cert_error(e) else 'تعذّر الاتصال بصفحة التحديثات'}
    return {'newer': False}


def _app_paths():
    """(نوع التشغيل، المسار الحالي): source / win-setup / win-portable / mac / linux."""
    if not getattr(sys, 'frozen', False):
        return 'source', os.path.abspath(__file__)
    exe = os.path.abspath(sys.executable)
    if sys.platform == 'darwin':
        i = exe.find('.app/')
        return 'mac', (exe[:i + 4] if i > 0 else exe)
    if sys.platform.startswith('win'):
        d = os.path.dirname(exe)
        inst = any(n.lower().startswith('unins') and n.lower().endswith('.exe') for n in os.listdir(d))
        return ('win-setup' if inst else 'win-portable'), exe
    return 'linux', exe


def _update_target(assets):
    mode, _ = _app_paths()
    want = {'source': lambda n: n == 'iptv_checker.py', 'win-setup': lambda n: n.endswith('Setup.exe'),
            'win-portable': lambda n: n.endswith('-windows.exe'), 'mac': lambda n: n.endswith('.dmg'),
            'linux': lambda n: n.endswith('-linux')}[mode]
    for n in assets:
        if want(n):
            return mode, n
    return None, None


def _sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def _download(url, dest, progress=None):
    op = _secure_opener()
    req = urllib.request.Request(_need_https(url), headers={'User-Agent': UA})
    with op.open(req, timeout=60) as r, open(dest, 'wb') as f:
        total = int(r.headers.get('Content-Length') or 0)
        got = 0
        while True:
            b = r.read(1 << 16)
            if not b:
                break
            f.write(b)
            got += len(b)
            if progress and total:
                progress(got * 100 // total)
    return dest


def _update_worker():
    import subprocess
    try:
        assets = _UPD_INFO.get('assets') or {}
        mode, name = _update_target(assets)
        if not name:
            raise RuntimeError('لا يوجد ملف تحديث مناسب لهذا الجهاز في الإصدار الجديد')
        if 'SHA256SUMS.txt' not in assets:
            raise RuntimeError('ملف البصمة SHA256SUMS.txt غير موجود في الإصدار — لن يُثبَّت التحديث')
        d = os.path.join(_DATA_DIR, 'update')
        os.makedirs(d, exist_ok=True)
        _UPD.update(stage='download', pct=0, msg='جاري تنزيل التحديث...')
        sums = _fetch_text(_need_https(assets['SHA256SUMS.txt']), _secure_opener(), timeout=20, limit=200_000)
        expect = ''
        for line in sums.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[-1].lstrip('*') == name:
                expect = parts[0].lower()
        if not expect:
            raise RuntimeError('لا توجد بصمة لهذا الملف في SHA256SUMS.txt — لن يُثبَّت التحديث')
        dest = os.path.join(d, name)
        _download(assets[name], dest, lambda p: _UPD.update(pct=p))
        _UPD.update(stage='verify', pct=100, msg='جاري التحقق من البصمة...')
        got = _sha256(dest)
        if got != expect:
            os.remove(dest)
            raise RuntimeError('البصمة لا تطابق — الملف تالف أو معدّل، تم إلغاء التحديث')
        log_event('update', f'{name} sha256 OK')
        _UPD.update(stage='install', msg='جاري التثبيت وإعادة التشغيل...')
        _, cur = _app_paths()
        pid = os.getpid()
        if mode == 'win-setup':                         # انتظر إغلاق البرنامج ثم شغّل المثبّت بصمت (يعيد فتحه بعد التثبيت)
            bat = os.path.join(d, 'apply_update.bat')
            with open(bat, 'w', encoding='utf-8') as f:
                f.write('@echo off\r\n:w\r\ntasklist /FI "PID eq %d" | find "%d" >nul && (timeout /t 1 >nul & goto w)\r\n'
                        '"%s" /SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS\r\ndel "%%~f0"\r\n' % (pid, pid, dest))
            subprocess.Popen(['cmd', '/c', bat], creationflags=0x08000000, close_fds=True)
        elif mode == 'win-portable':
            bat = os.path.join(d, 'apply_update.bat')
            with open(bat, 'w', encoding='utf-8') as f:
                f.write('@echo off\r\n:w\r\ntasklist /FI "PID eq %d" | find "%d" >nul && (timeout /t 1 >nul & goto w)\r\n'
                        'move /Y "%s" "%s" >nul\r\nstart "" "%s"\r\ndel "%%~f0"\r\n' % (pid, pid, dest, cur, cur))
            subprocess.Popen(['cmd', '/c', bat], creationflags=0x08000000, close_fds=True)
        elif mode == 'mac':
            sh = os.path.join(d, 'apply_update.sh')
            mnt = os.path.join(d, 'mnt')
            with open(sh, 'w') as f:
                f.write(f'''#!/bin/bash
while kill -0 {pid} 2>/dev/null; do sleep 0.5; done
mkdir -p "{mnt}"
hdiutil attach -nobrowse -quiet -mountpoint "{mnt}" "{dest}" || exit 1
APP=$(ls -d "{mnt}"/*.app | head -1)
rm -rf "{cur}.old"; mv "{cur}" "{cur}.old" && cp -R "$APP" "{cur}" && rm -rf "{cur}.old" || mv "{cur}.old" "{cur}"
hdiutil detach -quiet "{mnt}"
xattr -cr "{cur}" 2>/dev/null
open "{cur}"
''')
            os.chmod(sh, 0o755)
            subprocess.Popen(['/bin/bash', sh], start_new_session=True, close_fds=True)
        else:                                            # linux / source
            sh = os.path.join(d, 'apply_update.sh')
            run = f'"{sys.executable}" "{cur}"' if mode == 'source' else f'"{cur}"'
            with open(sh, 'w') as f:
                f.write(f'#!/bin/sh\nwhile kill -0 {pid} 2>/dev/null; do sleep 0.5; done\n'
                        f'cp "{dest}" "{cur}" && chmod +x "{cur}"\nnohup {run} >/dev/null 2>&1 &\n')
            os.chmod(sh, 0o755)
            subprocess.Popen(['/bin/sh', sh], start_new_session=True, close_fds=True)
        _UPD.update(stage='restart', msg='سيُعاد فتح البرنامج بالإصدار الجديد...')
        threading.Timer(2.0, lambda: os._exit(0)).start()
    except Exception as e:
        log_event('error', f'update: {e}')
        _UPD.update(stage='error', error=_CERT_MSG if _is_cert_error(e) else str(e)[:200], msg='')


def update_apply():
    if _UPD['stage'] in ('download', 'verify', 'install', 'restart'):
        return dict(_UPD)
    if not _UPD_INFO.get('assets'):
        update_check()
    if not _UPD_INFO.get('assets'):
        return {'stage': 'error', 'error': 'لا يوجد تحديث متاح'}
    _UPD.update(stage='download', pct=0, msg='بدء التحديث...', error='')
    threading.Thread(target=_update_worker, daemon=True).start()
    return dict(_UPD)


# ---------------- مكتبات المشغّل محلياً ----------------
_LIBS = {'mpegts.js': 'https://cdn.jsdelivr.net/npm/mpegts.js@1.7.3/dist/mpegts.js',
         'hls.js': 'https://cdn.jsdelivr.net/npm/hls.js@1.5.17/dist/hls.min.js',
         'pdf.js': 'https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/legacy/build/pdf.min.js',
         'pdf.worker.js': 'https://cdn.jsdelivr.net/npm/pdfjs-dist@3.11.174/legacy/build/pdf.worker.min.js'}


# بصمة كل مكتبة — لا تُشغَّل مكتبة تختلف عن الأصل
_LIB_SHA = {'mpegts.js': 'b83dccba1525ae65763b373a85a6513f0b533359292a90083b25b29977a75f90',
            'hls.js': '484054e8cd03d3f6d1781fb7f402bdc318d8a4c527f933a95c624e27cc9a9470',
            'pdf.js': '978fd1b2d134a98e98966186a97777bebf87d8e770dadab1ece3687e21a5aa6c',
            'pdf.worker.js': '38cde5311957b86bc3669f93e7d2566de333a90055ed6635bef60d9bf00e96f2'}


def _lib_ok(name, data):
    import hashlib
    return hashlib.sha256(data).hexdigest() == _LIB_SHA[name]


def get_lib(name):
    """يقدّم مكتبة المشغّل من مجلد البيانات، ويحمّلها مرة واحدة من الإنترنت عند الحاجة."""
    if name not in _LIBS:
        return None
    path = os.path.join(_LIB_DIR, name)
    try:
        if os.path.exists(path) and os.path.getsize(path) > 10_000:
            with open(path, 'rb') as f:
                data = f.read()
            if _lib_ok(name, data):
                return data
        os.makedirs(_LIB_DIR, exist_ok=True)
        _, data, _ = _get(_LIBS[name], 30, limit=5_000_000, opener=_secure_opener())
        if not _lib_ok(name, data):
            raise RuntimeError('بصمة المكتبة لا تطابق الأصل')
        if len(data) > 10_000:
            with open(path, 'wb') as f:
                f.write(data)
            return data
    except Exception as e:
        log_event('lib', f'تعذّر تحميل {name}: {e}')
    return None


# ---------------- إعادة كتابة قوائم HLS لتمر عبر الوسيط ----------------
def rewrite_hls(text, base_url, wrap):
    out = []
    for line in text.splitlines():
        s_ = line.strip()
        if not s_:
            out.append(line)
        elif s_.startswith('#'):
            if 'URI="' in s_:
                out.append(re.sub(r'URI="([^"]*)"',
                                  lambda m: 'URI="' + (m.group(1) if m.group(1).startswith('data:') else
                                                       wrap(urllib.parse.urljoin(base_url, m.group(1)))) + '"', s_))
            else:
                out.append(line)
        else:
            out.append(wrap(urllib.parse.urljoin(base_url, s_)))
    return '\n'.join(out) + '\n'


def open_upstream(url, srv, rng=None, timeout=20, ua_only=None):
    try:
        op = _opener_for(srv.get('proxy', ''))
    except Exception as e:
        return None, e
    err = None
    uas = [x for x in (srv.get('ua') or _cur_ua(),) if x] + [UA, 'Mozilla/5.0', '']
    for ua in (uas if ua_only is None else [ua_only]):
        headers = {'Accept': '*/*', 'Connection': 'close'}
        if ua:
            headers['User-Agent'] = ua
        if rng:
            headers['Range'] = rng
        try:
            up = op.open(urllib.request.Request(url, headers=headers), timeout=timeout)
            up.mo_ua = ua
            return up, None
        except urllib.error.HTTPError as e:
            err = e
            if e.code in (401, 403, 455):
                continue
            break
        except Exception as e:
            err = e
            break
    return None, err


# ---------------- تشغيل طويل بلا انقطاع ----------------
_TS33 = 1 << 33


def _sdiff(a, b):
    """فرق بين توقيتين (33 بت) مع مراعاة الالتفاف."""
    d = (a - b) % _TS33
    return d - _TS33 if d >= _TS33 // 2 else d


def _rd_ts(b, i):
    return ((b[i] >> 1 & 7) << 30) | (b[i + 1] << 22) | (b[i + 2] >> 1 << 15) | (b[i + 3] << 7) | (b[i + 4] >> 1)


def _wr_ts(b, i, v):
    b[i] = (b[i] & 0xF1) | (v >> 30 & 7) << 1
    b[i + 1] = v >> 22 & 255
    b[i + 2] = (v >> 15 & 127) << 1 | 1
    b[i + 3] = v >> 7 & 255
    b[i + 4] = (v & 127) << 1 | 1


class TsStitch:
    """يلصق بث MPEG-TS بعد إعادة الاتصال بالسيرفر: يحذف المكرر، ويسد الفراغ، ويكمل التوقيت والعدّادات،
    فيستمر المشغّل كأن الاتصال لم ينقطع. قبل أول انقطاع تمر الحزم كما هي دون تعديل."""
    MAX_FWD = 90000            # قفزة أكبر من ثانية = فراغ يجب سدّه
    MAX_BACK = 30 * 90000      # رجوع حتى 30 ثانية = مخزون مكرر من السيرفر

    def __init__(self):
        self.rest = b''
        self.buf = {}          # pid -> حزم الإطار الجاري (لا يُرسل إلا كاملاً)
        self.dts = {}          # pid -> آخر توقيت أُرسل
        self.cc = {}
        self.clock = None      # المسار الذي نضبط عليه التوقيت (الفيديو إن وُجد)
        self.video = set()
        self.off = 0
        self.touched = False   # هل بدأنا التعديل؟
        self.mode = 'run'      # run | dedupe | key
        self.step = 3600
        self.since = 0.0
        self.d0 = 0
        self.first = True
        self.stats = {'joins': 0, 'jumps': 0}

    def reconnect(self):
        """اتصال جديد: تجاهل الإطار الناقص وابحث عن موضع اللصق."""
        self.rest = b''
        self.buf = {}
        if self.dts:
            self.mode, self.since, self.touched = 'dedupe', 0.0, True
            self.stats['joins'] += 1

    def _key(self, pkts):
        p = pkts[0]
        if p[3] & 0x20 and p[4] and p[5] & 0x40:
            return True
        d = b''.join(bytes(x[4 + (1 + x[4] if x[3] & 0x20 else 0):]) for x in pkts[:4])
        for m in re.finditer(rb'\x00\x00\x01(.)', d[9:], re.S):
            c = m.group(1)[0]
            if c == 0xB3 or c & 0x9F in (5, 7) and c & 0x60 or c & 0x81 == 0 and (c >> 1) in (19, 20, 21, 32, 33):
                return True
        return False

    def _emit(self, pid, out):
        """يرسل إطاراً مكتملاً أو يسقطه حسب وضع اللصق."""
        pkts = self.buf.pop(pid, None)
        if not pkts:
            return
        p = pkts[0]
        o = 4 + (1 + p[4] if p[3] & 0x20 else 0)
        ts = None
        if o + 19 <= 188 and p[o + 7] & 0x80:
            pts_i, dts_i = o + 9, (o + 14 if p[o + 7] & 0x40 else None)
            ts = _rd_ts(p, dts_i or pts_i)
        elif o + 14 <= 188 and p[o + 7] & 0x80 and not p[o + 7] & 0x40:
            pts_i, dts_i = o + 9, None
            ts = _rd_ts(p, pts_i)
        if ts is None:
            if self.mode == 'run':
                self._out(pid, pkts, out)
            return
        if pid in self.video:
            if self.clock not in self.video:
                self.clock = pid
        elif self.clock is None:
            self.clock = pid
        if self.first:
            self.first = False
            if ts > _TS33 - 12 * 3600 * 90000:        # التوقيت قارب على الالتفاف — أبعده عنه
                self.off, self.touched = 900000 - ts, True
        t = (ts + self.off) % _TS33
        last = self.dts.get(pid)
        if pid == self.clock and self.dts.get(pid) is not None:
            d = _sdiff(t, last)
            if self.mode == 'run':
                if d > self.MAX_FWD or d < -90000:
                    self.mode, self.touched, self.since = 'key', True, 0.0
                    self.stats['jumps'] += 1
                elif 0 < d < 18000:
                    self.step = d
            elif self.mode == 'dedupe':
                now = time.monotonic()
                if not self.since:
                    self.since, self.d0 = now, d
                el = now - self.since
                # هل سيصل المكرر إلى موضعنا قريباً؟ (المخزون يصل دفعة واحدة، والبث الذي بدأ من جديد يصل ببطء)
                slow = el > 0.7 and -d * el > 1.2 * 90000 * max(el * 0.01, (d - self.d0) / 90000)
                if 0 < d <= max(3 * self.step, 18000):
                    self.mode = 'run'
                elif d > 0 or d < -self.MAX_BACK or slow or el > 2.5:
                    self.mode, self.since = 'key', 0.0
            if self.mode == 'key':
                now = time.monotonic()
                self.since = self.since or now
                if pid not in self.video or self._key(pkts) or now - self.since > 6:
                    top = last
                    for q, v in self.dts.items():
                        if q != pid and 0 < _sdiff(v, top) < 45000:
                            top = v
                    self.off = (self.off + _sdiff((top + self.step) % _TS33, t)) % _TS33
                    t = (ts + self.off) % _TS33
                    self.mode, self.since = 'run', 0.0
        if pid != self.clock:
            d = _sdiff(t, last) if last is not None else None
            if self.mode != 'run' and not (self.mode == 'dedupe' and d is not None and 0 < d < 45000):
                return
            if self.touched and d is not None and -self.MAX_BACK < d <= 0:
                return                                 # صوت مكرر
            ref = self.dts.get(self.clock)
            if ref is not None and abs(_sdiff(t, ref)) > 10 * 90000:
                return                                 # توقيت من بث آخر قبل ضبطه
        elif self.mode != 'run':
            return
        if self.touched and self.off:
            _wr_ts(p, pts_i, (_rd_ts(p, pts_i) + self.off) % _TS33)
            if dts_i:
                _wr_ts(p, dts_i, t)
        self.dts[pid] = t
        self._out(pid, pkts, out)

    def _out(self, pid, pkts, out):
        if not self.touched:
            self.cc[pid] = pkts[-1][3] & 15
            out.extend(pkts)
            return
        cc = self.cc.get(pid, (pkts[0][3] - 1) & 15)
        for p in pkts:
            if p[3] & 0x10:
                cc = (cc + 1) & 15
            p[3] = (p[3] & 0xF0) | cc
            if p[3] & 0x20 and p[4] >= 7 and p[5] & 0x10 and self.off:
                v = (p[6] << 25) | (p[7] << 17) | (p[8] << 9) | (p[9] << 1) | (p[10] >> 7)
                v = (v + self.off) % _TS33
                p[6], p[7], p[8], p[9] = v >> 25 & 255, v >> 17 & 255, v >> 9 & 255, v >> 1 & 255
                p[10] = (p[10] & 0x7F) | (v & 1) << 7
            out.append(p)
        self.cc[pid] = cc

    def feed(self, data):
        data = self.rest + data
        i, n, out = 0, len(data), []
        buf = self.buf
        while i + 188 <= n:
            if data[i] != 0x47:                        # فقدنا التزامن: ابحث عن بداية الحزمة التالية
                j = data.find(b'\x47', i + 1)
                while 0 <= j and j + 188 < n and data[j + 188] != 0x47:
                    j = data.find(b'\x47', j + 1)
                if j < 0:
                    i = n
                    break
                i = j
                continue
            p = bytearray(data[i:i + 188])
            i += 188
            pid = (p[1] & 0x1F) << 8 | p[2]
            if pid == 0x1FFF:
                continue
            if p[1] & 0x40:
                o = 4 + (1 + p[4] if p[3] & 0x20 else 0)
                if o + 9 <= 188 and p[3] & 0x10 and p[o] == 0 and p[o + 1] == 0 and p[o + 2] == 1:
                    if 0xE0 <= p[o + 3] <= 0xEF:
                        self.video.add(pid)
                    if pid in buf:
                        self._emit(pid, out)
                    buf[pid] = [p]
                    continue
                buf.pop(pid, None)
                self._out(pid, [p], out)
            elif pid in buf:
                q = buf[pid]
                q.append(p)
                if len(q) > 40000:                     # حماية من بث تالف
                    buf.pop(pid)
            elif self.mode == 'run' and (pid not in self.dts):
                self._out(pid, [p], out)
        self.rest = data[i:] if n - i < 188 * 4 else b''
        return b''.join(out)


class _Pump:
    """يقرأ من السيرفر في خيط مستقل، فنكتشف توقف الإرسال وإغلاق المشغّل فوراً."""
    def __init__(self, up, depth=24):
        self.up, self.q, self.dead = up, queue.Queue(depth), False
        threading.Thread(target=self._run, daemon=True).start()

    def _put(self, x):
        while not self.dead:
            try:
                return self.q.put(x, timeout=1)
            except queue.Full:
                pass

    def _run(self):
        rd = getattr(self.up, 'read1', None) or self.up.read   # read1: يسلّم ما وصل فوراً
        err = ''
        try:
            while not self.dead:
                c = rd(131072)
                if not c:
                    break
                self._put(c)
        except Exception as e:
            err = str(e) or type(e).__name__
        self._put(None if not err else ('err', err))
        try:
            self.up.close()
        except Exception:
            pass

    def close(self):
        self.dead = True
        for get in (lambda: self.up.fp.raw._sock, lambda: self.up.fp.fp.raw._sock):
            try:
                get().shutdown(socket.SHUT_RDWR)
                break
            except Exception:
                pass


def _client_gone(conn):
    """هل أغلق المشغّل الاتصال؟ (دون انتظار)"""
    try:
        r, _, _ = select.select([conn], [], [], 0)
        return bool(r) and conn.recv(1, socket.MSG_PEEK) == b''
    except Exception:
        return True


_RETRY_WAIT = (0.2, 0.8, 1, 1.1, 1.3, 1.6, 2, 3, 4, 5)
_LIVE_STALL = 8            # ثوانٍ بلا بيانات = البث متوقف (4 إذا كان البث منتظماً)
_LIVE_GIVEUP = 60          # مدة المحاولة قبل تسليم الأمر للواجهة


def _retryable(err):
    """رفض مؤقت محتمل: السيرفر لم يحرر الاتصال السابق بعد، أو تعطّل لحظياً."""
    return getattr(err, 'code', 0) in (401, 403, 429, 455, 458, 500, 502, 503, 504)


def _nap(conn, sec):
    """انتظار قصير يتوقف فور إغلاق المشغّل. يعيد False إذا أُغلق."""
    end = time.monotonic() + sec
    while True:
        if _client_gone(conn):
            return False
        left = end - time.monotonic()
        if left <= 0:
            return True
        time.sleep(min(0.15, left))


def pump_live(up, url_of, srv, conn, write):
    """بث حي مستمر: يعيد الاتصال بالسيرفر عند أي انقطاع ويلصق البث، والمشغّل لا يشعر."""
    st, sent, fails, last_ok = TsStitch(), 0, 0, time.monotonic()
    ua, head, gap, t_first = getattr(up, 'mo_ua', None), b'', 0.0, time.monotonic()
    while True:
        pump, got, why = _Pump(up), 0, 'أغلق السيرفر الاتصال'
        t_data = time.monotonic()
        try:
            while True:
                try:
                    c = pump.q.get(timeout=0.5)
                except queue.Empty:
                    _touch()
                    if _client_gone(conn):
                        return
                    calm = time.monotonic() - t_first > 12        # بعد 12 ثانية نعرف إيقاع السيرفر
                    if time.monotonic() - t_data > (min(_LIVE_STALL, max(4, 2.5 * gap + 1)) if calm else _LIVE_STALL):
                        why = 'توقف السيرفر عن الإرسال'
                        break
                    continue
                if c is None:
                    break
                if isinstance(c, tuple):
                    why = c[1]
                    break
                if got:
                    gap = max(gap, time.monotonic() - t_data)
                t_data = time.monotonic()
                if head is not None:                   # أول البيانات: هل هو بث TS؟
                    head += c
                    if len(head) < 1504:
                        continue
                    c, head = head, None
                    if not _looks_ts(c):
                        st = None                      # ليس TS: مرّره كما هو
                if not got and sent and st and c[:1] != b'\x47' and (b'<html' in c[:400].lower() or c[:7] == b'#EXTM3U'):
                    why = 'رد غير متوقع من السيرفر'
                    break
                got += len(c)
                d = st.feed(c) if st else c
                if d:
                    write(d)
                    sent += len(d)
                    last_ok = t_data
                    _touch()
                if got > 400_000:
                    fails = 0
        finally:
            pump.close()
        if head:                                       # رد قصير جداً
            write(head)
        if st is None or not sent:
            return
        log_event('stream', f'انقطع البث ({why}) — إعادة الوصل')
        while True:                                    # إعادة الاتصال
            if time.monotonic() - last_ok > _LIVE_GIVEUP:
                return log_event('stream', 'تعذّرت إعادة الوصل')
            if not _nap(conn, _RETRY_WAIT[min(fails, len(_RETRY_WAIT) - 1)]):
                return
            fails += 1
            _touch()
            try:
                up, err = open_upstream(url_of(), srv, timeout=10, ua_only=ua)
            except Exception as e:
                up, err = None, e
            if up is not None:
                break
            if fails == 6:
                ua = None                              # ربما تغيّر المطلوب: جرّب كل الهويات
        st.reconnect()


def pump_file(up, url_of, srv, conn, write, start, total):
    """فيلم أو حلقة: إذا قطع السيرفر الاتصال نكمل من آخر بايت وصل بدل إيقاف الفيلم."""
    pos, end = start, total
    ua, fails, skip, last_ok = getattr(up, 'mo_ua', None), 0, 0, time.monotonic()
    while True:
        pump, why = _Pump(up, 12), 'أغلق السيرفر الاتصال'
        t_data = time.monotonic()
        try:
            while pos < end:
                try:
                    c = pump.q.get(timeout=0.5)
                except queue.Empty:
                    _touch()
                    if _client_gone(conn):
                        return
                    if time.monotonic() - t_data > 10:
                        why = 'توقف السيرفر عن الإرسال'
                        break
                    continue
                if c is None:
                    break
                if isinstance(c, tuple):
                    why = c[1]
                    break
                t_data = time.monotonic()
                if skip:
                    k = min(skip, len(c))
                    skip -= k
                    c = c[k:]
                    if not c:
                        continue
                c = c[:end - pos]
                write(c)
                pos += len(c)
                last_ok = t_data = time.monotonic()    # الكتابة قد تنتظر المشغّل طويلاً (المخزون ممتلئ)
                fails = 0
                _touch()
        finally:
            pump.close()
        if pos >= end:
            return
        log_event('stream', f'انقطع الملف عند {pos * 100 // max(1, end)}% ({why}) — استكمال من نفس الموضع')
        while True:
            if time.monotonic() - last_ok > 60:
                return log_event('stream', 'تعذّر استكمال الملف')
            if not _nap(conn, _RETRY_WAIT[min(fails, len(_RETRY_WAIT) - 1)]):
                return
            fails += 1
            _touch()
            try:
                up, err = open_upstream(url_of(), srv, f'bytes={pos}-', timeout=12, ua_only=ua)
            except Exception as e:
                up, err = None, e
            if up is None:
                if fails == 5:
                    ua = None
                continue
            m = re.match(r'bytes (\d+)-', up.headers.get('Content-Range') or '')
            if getattr(up, 'status', 200) == 206 and m and int(m.group(1)) == pos:
                skip = 0
                break
            ln = int(up.headers.get('Content-Length') or 0)
            if getattr(up, 'status', 200) == 200 and ln == end and pos <= 200_000_000:   # لا يدعم الاستكمال: تجاوز ما وصل
                skip = pos
                break
            try:
                up.close()
            except Exception:
                pass


_HLS_KEEP = {}             # آخر قائمة سليمة لكل بث + رابطها النهائي
_HLS_LOCK = threading.Lock()


def _hls_get(key):
    with _HLS_LOCK:
        return dict(_HLS_KEEP.get(key) or {})


def _hls_put(key, **kw):
    now = time.time()
    with _HLS_LOCK:
        for k in [k for k, v in _HLS_KEEP.items() if now - v.get('at', 0) > 300]:
            _HLS_KEEP.pop(k, None)
        _HLS_KEEP.setdefault(key, {}).update(kw)


def probe_upstream(url, srv):
    """تشخيص بعد الفشل: حالة السيرفر ونوع المحتوى (يفتح اتصالاً قصيراً ثم يغلقه)."""
    up, err = open_upstream(url, srv, timeout=12)
    if up is None:
        code = err.code if isinstance(err, urllib.error.HTTPError) else 0
        return {'status': code, 'msg': _http_reason(code) if code else _net_reason(err)}
    try:
        ctype = (up.headers.get('Content-Type') or '').lower()
        buf = up.read(4096 * 8)
        kind = 'ts' if _looks_ts(buf) else ('hls' if buf[:7] == b'#EXTM3U' else
                                          ('html' if b'<html' in buf[:200].lower() else 'other'))
        return {'status': getattr(up, 'status', 200), 'ctype': ctype, 'kind': kind, 'bytes': len(buf)}
    except Exception as e:
        return {'status': 0, 'msg': _net_reason(e)}
    finally:
        try:
            up.close()
        except Exception:
            pass


# ----------------------------------------------------------------------------
#  الواجهة
# ----------------------------------------------------------------------------
HTML = r"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mo IPTV Checker</title>
<link rel="icon" type="image/png" sizes="16x16" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAABZ0lEQVR42qWTSyiEYRSGn/M1ZtwycstqZrJhYcVOkUyREtmwHTVlUmSJYuGyUEr2s5glKxYWFkiEFStNRGKWQ265lPl/x0I0k2u/Z3P6Tp2nc976BFSKu+76jLxEFKkUyOIHFFLACWj0cqFwVkq6rwcFmcUBLzBsUIngEEEjRiDgWKBSbhA8yXkvyXkv4RY3AOEWN++9X1bwuNLfU6EcyosM/e2eP2+RIbi4UwY6PCRvlTKvfPTLcq4Yq4vR6NsHYCNRw/hOiORTESZd0Dv3iGW/1XQm6qO0V2yyehgg3/VAV9U6E/VRgEzBdtyieeSe7biVIQj69niys5heD9IZ62H3zE/Qt/dZAHBwbv9697Ntvs7gO9YStbT6dxhqWqWjOk6uO8XiccPfBaNbYVK2i2DVPvdWHsunbyECSGn3jfIPjKLnTodVOTIoMed/gSWXaOEM3GaraBsqlSI/56KKhXCCyopoweQrfuJ6F2qZiscAAAAASUVORK5CYII=">
<link rel="icon" type="image/png" sizes="20x20" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABQAAAAUCAYAAACNiR0NAAAB3klEQVR42q2Uz0vTcRjHX8/HsR8FTbPEKPTrJVe3VjjtHrEN3MVQ2MWkjtq5EA+DhG5SnSywhEGhhyC+jegP0EUKXUormGXRD4W5Q26OtafDYBjT2trel8+H54HX88D7eR4BYFjdrdtbtwwSUrBEcFCFVCkgpFCxNw8cus4DyUnrUCYgRX0oQjd1SOGtFDRqRIuhemEAAqe0yfQbVAZplESDRsBqGFDV50Bw/XjkLcduzGS5/zzPlYtOJi97yvG2ocy/GxTxVrh5c9hD+2HDaL/rv5p0VFaBscj+sAvWS8b88/haPgKwku7k9vIAL9Z6ADC1VA92LRAPx/C3reBsyuN1/yRw7A3xcIxg18LewHuJ/B/vbo365wFY+nSc8PQIi2udFbkK4Phsllg8x/hstgJ4suVz6WOE5LpFZGaEa08ipLfd5ZzZY524+3QH1SonpQhFlf1N+ZvepU9wrn0VUSXQsc5kyKbXKpnz6lt37abcWR4A4GzHF55dnS7DdudqAiZSfUTtCZa++9j55SKTO0jy62mi9gSJVF9p7I4ObikNlFFltWGrDEmD6OPGHQexhUvqPGIyiwJn6qS93ig29xjmJL/p8Z5XlSmF96oUqr9WFFA+qMrUhqe5lznJ/wbWFKogqGKPVQAAAABJRU5ErkJggg==">
<link rel="icon" type="image/png" sizes="24x24" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABgAAAAYCAYAAADgdz34AAACdklEQVR42rWVS0hUURjHf+fOQ2UcxknzQY9RsUBLhLJFmzYKPQip8BGWNURSIFHkyk0EtWjRFNVKhMaUQsukhFYqQZsQp9AwB7GnL2Jq9Nago+PcOS2qEXEaEWd+q+/w55wfH+fe7wj+YqlWrQZNXhKSEonYIwRG1oCUBASyX0JPQCp3fz2xTAMIgNSKmaNCiPtCkEIMkDAjkWe97dZOYTmm5hoN8h0IEzFFzgYQRYrBwLXYHw4gTAYprypIdhMnhKBQEZAdL4GUZOsRJAB42izhoL7JT2tvAICaEiOO2qRwln785xo6EBZ9pODGmSSGv2rhej1EFBh04Kw3heuYCwAyrSLqxgRdgCt7mym19ZOV7GXKl0b3WDHXX9tZ0Jb+USXS5gc9gYj1P3ZljPCy6gK1RV1kmb6TqA+Qa53iXFEXvZUX2Zn2MbqgwenHNarhGtVocPpX5KU2F3nWSTw+E+XNp3k+tCOcbd8wzoGcvuiCoAZ2xyx2xyxBbWV+JO8VAP5FI2OqlfMdFVS1nML9LQOAEtub6AIAjyrxqDJitsXsWbb2LSTywl1A9cOTAGxLmVhdEI1xX/qydXLCPIcLhnl0ohWAUXXz+gTPPuwDIMkYYKtVpaniMW01LeRn/ums+0vx6p9pNG67Ktlv66Mw/ROddidG/dJFDf3I4d7b8vV1sBgycKjzJo2DZUz4MpgPGvmsZtE4WMbBDgeLIcPSuNhY9Z+bjBGKlIzEbZpCn4JggPgZBpRQUHcNKefi8BjMSaG7o0w/Nb8PSepifX5IUudtN7vDIzO1ypevSO2WRBaA2CQEujW+XhrISYEYDgndZW+72Q3wGwon32xoRi1CAAAAAElFTkSuQmCC">
<link rel="icon" type="image/png" sizes="28x28" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABwAAAAcCAYAAAByDd+UAAAC/UlEQVR42r2WWUhUYRTHf98dZzHTMXQmoSy1aKGHCrGHJGgZ2sweWtQkwTayHoLKSuq9JDAs0qgoEEPNgmijl6yUSqiBTAqzPdrE0RpxRmdRvx7SyWlGrSnv/+VyvvO//L/zv4d7jmAQYjLsFkXIHIlIQTJDCAQhQEokyCYBj/sQF9qro28P5ASAab0jTio9xQIyGQVISaWQYXtsl8a2hAGMphiAEGyQokcBskRsZkeWQFaiAiRig4Lsy0MtyL48RQgxQzVBQYICjFdNT4o4ZSDIS9PTUBJF/lr9kC/sW2eg8VQUW5bpQq1QL0yZdgnwrsxIRL/W2VseDpV1+3EP54azdflPIbcX4nM6QtL0VRgxqLBtK3Qc2RTuiws3/xID0GtDtzVsqMSWZTp0/dmcJcNbaNQ72D77KgsmPmVWzDuetydS93EOZxvTsbsj/V0dsLS1yvhXNzVn/bR0ZVI9xxcVYzQ4Azh291h239nFzbfzAy0NBZOjWiixFGE0OJESnrf4N3y03sFJyzESjF+HF4zP6aC+qdcX1zf1Bm2SgnnlRGhdANS+mcKa85s4cCMNe7fBx4nQutiXUjG8oNsL2YUOrjz0cvm+l+xCB25vIG+2+bVf7PTqKHmQyuJTOym3JuPp0QAwM+b9yE3jdMP2E13DWhof2Rq08V/azOy/kU6vFOSmWJk0iPdP3/BjpznIaR/TYm0cXXWN7LlPAHhlnzhyhX+CZ21JTB332ReP0XrYmGzloKWGKIP7F8+W+H8Ei6xZLE14xBitm4VT33B96zmmm21+nC6vnjONqwMt7fb4P4Phd07zt8kU1O3w5X8XAyio28Gr75MCBS/WenC6oPLe0IrBOFUvLKRWlFLzIZlPnSY8vWF86jRR8yGZ1IpSql5Ygv9p1IIiJc2qDXxJs4KgQcWJ36Ag5Wn1Jr6mVGmrHncXKctU8LPMVh1ZpwC4NJp8oG0U98N2l1ez17d5958KU0ZHAZABTJAQ+y+rvoA2hPyCFBdt1cZCEBLgB3AlGHQ4y7KcAAAAAElFTkSuQmCC">
<link rel="icon" type="image/png" sizes="32x32" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAADcklEQVR42sWXXWxTZRjHf+/bzSbr1+jWzWnAjXXaDNyCF6ygcxONUYM3GmKXiAkaL4wmkmgY8Wbc+EEIHxH1woSgF0IzIzEhceGCgE4gJJJtMgazqyKOsbYrtN1KNsnO48Vs3Wwzq6s7/5vz/t/znPf5v+f5eM9RzMfTYq1wJLcr5GGgWSm1iiJARK4BA4I6E590HaBHzWTuqczAE0i1ihiHFDTwP0IgpJR+JRZ09mYFuAOpjVqMXgWaZYCAMSv60VvdzjOKrWLz/J4cAOpZXoRjd7madcV0YosJzgHqK6YTW7RWtGMSlFJ+LSi/eQLErxXUmiUAUT6Nwprhz7aU8v1eB2f3OfD7LHmf8fssnNvv4MS7djY2lizxFWBVnhcSkuHf7XHgWzlXibdnYHPXFINXZ7P2D9ZZOL7LTtmfkq9GDNa/ObkkDQvqPuMcoMwKwZ02atxzveqeCsXRTlvWOUBt9dLbxqIrVJUrjnTaqXTOXavKVdHT4B+DuOY+zdCnzoIXrCq7yevrjtFSM8QD7msM31zF+RuNfNz3HNHb7tw0mJ8D0aDrX++gKpDMNtita07QteEwTms6xy41Y6Pr7Mt8MfTk/COoeL1//d2X2dv+EU5rGsPIDZXTmmb/YwdpqRkqPAeu/GYs4Jf/xjMo1Xc4+MS+LD8Z8tK4ewenR3I7/IebDlCq7xQmIPDBFKHrc07H4kLg/am8dk2eMHWu8SyPph38esvNtmAHLx3pYDTxV2jrym/Q5AkXloRjcaH17Uke8loYGTNIpCWv3drKn/POx9J2jl1s5sLoSl5tOcf2tt6s/YWIr7AqMAR+CM0WofH/xzIsBIMTq/POV9qmaKsP894z33CvK5nXvigC+qIN9EUaWFcdAqDanqLWHeeT57+irX5heAaiXvqiDcUtQ0MsdH77WpZv8oa5tGNPjvNZQ/PW6TcwxJJfwPCokXdciE1/7H6CVx6fW1TnT9ZDFzfzY8y7YM5iW7tzV4ZMJIWmOgvxlLC7e5qfrueKWMym55cNfH7pKZQSLMrAaU0zOLGar0da2dbzDsfDjyzeis2AFmHYtA8iYVij6Ddt+4p+LZgnQKBfa6PkM4RxE/xHpnXJYR370j5uaF4UMJZx54aIdKSP2iMaIB4sP6mUbhcILYPzkFK6faJ7xancI8KE3/M/APYBTSaCXh8vAAAAAElFTkSuQmCC">
<link rel="icon" type="image/png" sizes="40x40" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACgAAAAoCAYAAACM/rhtAAAEaUlEQVR42s2Zf0yVVRjHP+e8Fy5wL7z8uFikSCghDGLNxsI2tfXDNMvc1MmcRvMPLbfGH7aJs5LNwoTNNtNmrIWtJhm52lrgKttsRZjIr1GZKZRLE+6lQC/i5d73nv4oxRv3Xi4K+D5/3fO83+c9n/ee5z3Pe84RBLGk1ZfzNYwlQvGAQhUJIaYzCaaUOi8QTQqaDKEd+ftQfOf/NSKg9ayKSb0yUK7gRSHQmEJTCkNApTNR30618I4CTFrhLtA030dCMIfbaApahV+td9YltY0APqXiUuMGOoDZmMPOOnU9l2rhlQApcf0VJoIDmJ3aP7ADQCSvujRPSv+3AqSJAFHg9ws5X0rpLzUb3H+5JzW/sUEKVA4mNSVEjlSKuzEtocqRQgj9Vu5hjYL8DA0hJmGYhdBH5V7WXZK6bTa6anRqy2xkTw+dnvkZGs17Evh6l53G3fHMmTHxqSxSV/erGx1HXrUzN2ukiLguKR7bepnzfQEyZjgEX1TE40gY+etazhgsfsk9oYCjHrkgM7DCORIEB8vs2KwjPpsVDm6xB8AB5GVMfHUcBWgJ0kduuqRmsw0hQAio2WwjJ10GzceJNkukwocKLOx4Jvb676mycfW0YUn0TXVyp83Fpvs+Id/RRU7KOQBO9c2k0zWL/e3LueBOjfwl6f3wlmYdphUPBLSX33OMqgVvoccMBtX3e+yUHi2loXteZDk4UWazDPH2okqqF1WFhANItLp574nXqFy4D6s2PHWAGfpFls5qDPD96nKE1K/J/ZKspD9uDvC7n3wR+a5ZlPSy79HdRGsjmk8781iw9wWe/3hl0Jhozcebj7xBlPSOH3Bd1SDtXcb1dke3wbqq0MNWmHaKPEd3gM/jtaAUfNAyl2mv7ODAD4WjK5Ojm8K0U+N/i91DsKzczcr50fRdUjQ0e1EqtH5mfE+Y+i+54pWU1T/J/u8f5EBxLTl39AbENnLv+HNwaBjePzpM/YnwcADp8b1jP7THSuefaTxevTFs7KTMuCd7xl532a0eMpP+oqa4NmzspAB2OjPDfEIp4ixedi39jJLC5jFjJwWwdyiZhu4ilmQ2XffFRvkQQlFyfzN7VxwOGtfQXUTvUPLkAwJs/WYjD6efxGr5d9pYlv8jeWkXmZ3SF1Q/OBzLlmPPjT0P+ozw7Ui1F9yp7GlZFbiWDAEHsPP4Wi4OOsYG/PmcEbY9Hm3ViTWU1G+j32MPeY+BqzbWfv4y1R1PB72u2fLLym90/NbjJ2OaRqJN0nrWoOLQVX7v9QcNjkR7pj+dw6cXAnDVF01clIcrvhhaerKp75rHpq820+7MjvxrxmwmgR4T8/VIFG3mXRfTJsHEgNAmlZDvovCYb1OBYZR4R7oOJZxWqNfNty/DdmedfkYCuFRihVL8YqKtt9a+XL1yZKKuE8MobaNJhtYQfrWecuEPqCSuuvhjTl2PRrFTKYzbAYZilytRj722Pz16l58bjiGUsVhA0ZQcQwiOG2gNwY4h/gGypaQkljMVrQAAAABJRU5ErkJggg==">
<link rel="icon" type="image/png" sizes="48x48" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAFaklEQVR42tWaa2xUVRDHf+fcbpd2+0LbWoWugq2UgqilVjHxgUCK0aCClSrEmKhf1IpRCRXfkUdqxAQ0QUgUEwPtplBjiBFMlBoSRaW8LC3GtlBatfSBXdpS2N17xw8YdOHudqHQdv/fztwzk/nPmZlzz7lXEQJXFPXkKm3OUcKdKLIVZAKjGBqcEjiK0CCKnWB82eVJrLebqM4VJDzckx4Xa5WBPMnIwoZ+n1Ha+0Vie0gCyXO7x8c6+Aa4npEIocGnmO31pDSeRyC1qHuqUnyNIo2RDKHdUuqBLk/yLwAagCKJQ7N+xDt/JuTpCvmYeyTmLIE05X1LQR5RAgV5qendrwOoK4pPZhriO0qUQZATynJM0FpOzyMKoVBJov3FWokqJEqhRBVqUTIxWgmIkolaicqI4hXI0Cicl9JobAxMvtZAqSEpBKe2k2ddo6l8zUXThmTKS11kj9ER2ct1a2o+TOK7sgR+/CCRXLe+/BzS5nfLucJtyxLIyzLOjjtPCIWv9dLSYYU05E7TbFueQGrSf6Hf32Qya2nvZSVgG6Ip44ygcWqSwvOqi2SXfV4kuxSepa4g5wEmuo3LvgK2BGIM+7QqL3XhOOeZw4DyUhfXX61t62FYCIRCfrbB2pL4INnaknjys41h60QXXGVzbnfwxuNnzjVvLhjFnNsdw9pKL2qRS+Y4uWGMQeHUweVIzpVHmOGuIe+q38i/6jcAdh+bQE1bDt+15HGo67qL60LtFcmXLELpxd7zZE7Dx+JbN/HcLVUY2r6zmZbmo73zKPt5AQEr5tKl0GAxKbWJHfNLeGHq5pDOAxjaYtHUSrbPe4nJqY2DJ1DTYA7qOUC8o59PZ68ga/QfERO+Mb2JT2avxKH9gyNQvLKPxr/sI9bwp0Xxyr4BbSy97XPGJbcFyVZV381Pze6weuOS21hSsHFwBLx9QtHyXrp6gkumq0d4dEUv3j4Jq39rRh1PT9l6nvyz3QXM+PhZnih/jLYTiSH1n8/bQkFG3eBqoLVTmPduL21/n3H2cJtF0bI+WjtlQN1npmxFK5t5IojAtvocpry/mLJvp3Paf37RaiUsnLR98G207qhFfskJbhhrcLDZRCQyvazRrWEPuSf9TkRg1ffTWb/rDlY9+CUPTa4NmpZtY+OiupAvALVHIncewB18H2V7NaUUnPTHcqwngacqirl37bN4+/+7DMxOaR2+NnrKvLAd2xnj//ddywxrI2aoCNR2jude955QVwygQARcsT4SnadtU6i2c/wwEugIRUD+3SN8gPDy3dW8eNdOnI6ArY1hS6HyQzM5HbBJI6VwGAHuy6njwCvvs2TGDlvnfWYMG+tnDd8KNHaPZc2eIhYXbAqSz73xAPdPrKPA3RJW/72fF3DYO2Z434VW73mE/e1ZQbJ3CrcP6Pyv7eP5aO/cyHfigBl+HAoD6fnMWF6ufh7TijxupqVZtGMRlhiRE6g/aoYdh0Ikegc6sshcV8XqmqKwRExLs6bmETLXVVHbGfpzheGaXPr2ucIjxyyuTTdIcWn2Npqs8Jyiud0akECkepZodrbezFeHp9HszaDHH0dS7El6ffFUt9xCxaGZvPXDU1T9fg+W6As/0EQTNFEODRyLVucFadaC7IriBdingeooJlCtlRW9BJRFte6oHL1PwBN9+Y+no3L0Pg0Q8DuXAKeixnmRHkvFLj7bRrur4prNgJGP0BUFoe/yi7rpeEV8S9A+cHxL4kGf4jaEhhHsfqMvQIG3MuWw7Ubm9aQ09otxB0IZ0DmCHO8U4b1+y5jmrUppCvu3yv9x5fy/52pRCwVyFeJGqbghSvJ+UapFCQdNYdPxypTNoab+A+VQBunee97cAAAAAElFTkSuQmCC">
<link rel="icon" type="image/png" sizes="64x64" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAHBUlEQVR42u2be3DVxRXHP/t75Cb35kneBdrcRAw4BiOPkg4ybRyUTGvSSIq0YEcrMtZ26IyCmgRGtFOgMlCnoSOMCDITH6SRx0CtMiAyTOsUisgrBGgCOJGGQB4379zXb/tHxtj03uQ+YmySm/PX7+7ePbvnu7vnfPfs7yfwQ+KL2qYqmlwgMeYLSEOKJARJjCSR3ELIW1JyTaAckUJ82FgRfcVXMzFYZcxCW7qusV0I7mcUipQcdbpY3ro39mpgAORLc0KErVggnkdgYjSLxC6FWN/YFv0KHwi7TwBiltjidJfcJ4T4PmNIJPIvDkN5rK0ypnlAAOIWt9+tStf7QohvMwZFIj93u/SClj2R574sU/pqH5fhmnS/PlaN751t8R1Ndb7GD6TmAUBCl60YwfcY6yLE3IQk25p+W2DCwq5JquaoGfUOLwDH6FbCpjTvNtcpAIpu/1PIGN877SZF2rcAiNiftqTpUlwjBMUppFXRDJFHiIpmiDxFQGGoAoCQeQqCbEJXshUksSG7ABDhSkh5f89wGKsQyiIwhTYA/c4C4wCMAzCgpMQJsqwqihh6h6oC+XN0nngwjOQ48f93A4mLbXKgyogw2LXKQu703tNjY5ukdFc3+z9xBtVZtFmwu8TCrCkqAA4XPFXWxfsnnSNzBTyZZ+ozHiAhWrBthZkHZmgBd6Sr8PYLXxkPEKbBxmURI3cLWFM8qxUBO5+xkJ2uBtTR1hVm5mR6tkmMESTFipEJgKZ6H5hJh90lFtKS/fOhG34RQUGOPmC9SRcB5DMM7oir4464OoQwhn4gCrbhhCjBn0stLFjdQUvHgG6EX+ebWLYgbEiDzIj9guXTDzI9sYa74q9j1nuTu11OE1WNVs43ZrD9XD61tknfHAAAackK7622kP9SB112z/qCHJ0Xl4QPias+fc9+SnLKCdccHrVm3c7s1EvMTr3EkmmHWX/i52w7U+jruuPr5QFZVpXy5yweIXJOpsq2FWZEkNt7cnQD+wpLefm+HV6N/18J1xz8du4O9hWWMjm64ZslQvPu1tjyK3Pf76mTFd4tjkRTCTJvabD1gU3MnXg+4LZzJ57ntfmb/fYPyuBXS9LvjhfN03l+UTjJcYL31kQSOYTotjzrIN9NqQ66/ZzUiyzPOjh0AESA63dVkYljG6NIigk+rKXF1FOSU+5R3u3UyN60krdPz8CfeSnJKSctpn54tsBf/zkwc4uP8m58S4fkxCW3T92PTjuERe/xKG/tjqCmKZGnKh9h5qvPcrw2fVA9Fr2HR6cdGh4A1pb3cPCE//S1yw6L1nVyrcH3vpyVctnXjS9Xbifw0I4nWfjm41xtmhC0rqB9gNuQ/LKsi9M1vmfUbcATf+jk3DW3X87v3uTLfu1ctyH4uHYK2ZtXsfJAAS3dnk4nO+mKT2cYlA8QQuB0w+INnVz+YvAOVm7v5uhZl5+E5wYRfoS8r8ag4jYU3jw5mykbSqk8e48HT8iIvTF8YbC1U/KTdR3cavW+UjbvsfPOxw6GWxQh0YSBEgQ1HjIPaGiRLPqdJx2uOO7klcqegHTV2ibS5TQNwAn7P0kp0VU3qmLw2OxTVBf/nqLp/XlDtyuMWtvE4aPCX0p1nUHuC+385sfhTJ2kcvyCk1f32YN4pUWhujmNmV78gOj3ZKAqkJvxLzYVHCA9vtmrvotNVqRUhh8AgH83SYp3dg9Zz4XbVq8A9A1YMchIaOSPhfuZl37Vp65hPQwNh+yq+iE/m3aEMLW/44zQnaREtfFy3ocsufe0zzOGw62x8/yPRl9StKoxnY0nl3qUx0T0UFO6nqUzTvt1wNp4cinVzdbRmRXe8lkRJ+rvCrr9qZuZbPmsaOhRwOX2Ht6cLhnUwPzVJ6XCio+eodMZeC7BZo/k6cPP+XR+fgFw3Qt17bTDzZbgAAhE3/XWVKyvV/Li35fR4/KdUepxhbH2b8u48413+bwt5evhAW8dddDU3n9wZft7gl6agesTbDvzMLkVZXzakDngvz5tyCS3ooytZx8OKBvk814AICoCHpypkxij8MlFl1+cfrj0RYZ1Eh/ezoTwVoSA5p5omrqjaHdEMiwXI4xfjY0DMA7AOAAhAEBDCNvfoEiJLXTtlzcVgfxHCL8ldkYxJMdC1X5DckyRqukjKQk5MtRrs+mw0rzbXIeQBwi994QPNFWabygAbrQ1UuIOodl3Gy5tdR8PaKmIuiCQb4XQ/L/RvCeqqh8RskvlWZAXxr7jl1UOKUq9fjaXsLAzFd1xSiC+NUbtvyqd+n2Ney31Xqlw415LvcNQsqTk6Bg0/gOHyqz/Nn7Qb4cTHml5SQixdowYv+Z2Rey68Y+nAwWgbzUsbrtTSJknMeYLgXVEfz4P1wXKEcMlDjXtib7kq9l/AF55kEEKPKiKAAAAAElFTkSuQmCC">
<script>window.__PROXY__=__PROXYJSON__;window.__TOKEN__="__TOKVAL__";</script>
<style>
:root{--bg:#0e1318;--card:#171e26;--line:#26313d;--text:#e6edf3;--mute:#8b98a5;--acc:#3b82f6;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--off:#a855f7}
*{box-sizing:border-box}
html,body{max-width:100%;overflow-x:hidden}
body{margin:0;background:var(--bg);color:var(--text);font-family:"Segoe UI",Tahoma,"Noto Kufi Arabic",Arial,sans-serif;font-size:14px}
header{padding:clamp(8px,1.2vw,16px) clamp(10px,1.6vw,26px);border-bottom:1px solid var(--line);display:flex;align-items:center;gap:14px;flex-wrap:wrap}
h1{font-size:20px;margin:0}
main{padding:clamp(8px,1.4vw,22px) clamp(8px,1.6vw,26px);max-width:none;margin:0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
textarea{width:100%;min-height:170px;background:#0a0e12;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:10px;font-family:Consolas,"Courier New",monospace;font-size:13px;direction:ltr;text-align:left;resize:vertical}
textarea:focus,input:focus,select:focus{outline:2px solid var(--acc);outline-offset:-1px}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:12px}
.row > button{flex:0 0 auto}
main{overflow-x:hidden}
button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:9px 16px;font:inherit;cursor:pointer;font-weight:600}
button:hover{filter:brightness(1.1)}
button.sec{background:#26313d}
button.danger{background:var(--bad)}
button:disabled{opacity:.45;cursor:default;filter:none}
label.opt{display:flex;gap:6px;align-items:center;color:var(--mute)}
input[type=number],input[type=search],input[type=text],select{background:#0a0e12;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit}
input[type=number]{width:66px}
.stats{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);gap:clamp(4px,.6vw,10px)}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:clamp(5px,.7vw,12px) 4px;cursor:pointer;text-align:center;user-select:none;min-width:0;overflow:hidden}
.stat .small{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:clamp(10px,.8vw,13px)}
.stat b{display:block;font-size:clamp(15px,1.7vw,26px);margin-bottom:2px}
.stat.sel{outline:2px solid var(--acc)}
.prog{height:6px;background:#0a0e12;border-radius:4px;overflow:hidden;margin-top:14px}
.prog div{height:100%;width:0;background:var(--acc);transition:width .2s}
.tw{overflow-y:auto;overflow-x:hidden;max-height:68vh;min-height:260px;border-radius:8px}
table.tight th,table.tight td{padding:5px 4px}
table.tight{font-size:12px}
table.tight .icon{font-size:12px;padding:1px 2px}
table.xtight .acts{line-height:1.5}
table.xtight .icon{font-size:11px;padding:0 1px}
table.xtight .typesel{max-width:52px}
td{overflow:hidden;text-overflow:ellipsis}
.datain,.namein,.notein{min-width:0 !important;text-overflow:ellipsis}
table{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed}
th,td{padding:7px 8px;border-bottom:1px solid var(--line);text-align:right;vertical-align:middle;word-break:break-word;overflow-wrap:anywhere}
th{color:var(--mute);font-weight:600;position:sticky;top:0;background:var(--card);z-index:1}
.thf{display:flex;align-items:center;gap:4px;justify-content:space-between}
.thf span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
th{white-space:nowrap}
.fbtn{background:#0a0e12;border:1px solid var(--line);color:var(--mute);border-radius:5px;padding:0 5px;font-size:11px;line-height:18px;cursor:pointer;flex:0 0 auto}
.fbtn:hover{color:var(--text);border-color:var(--acc)}
.fbtn.on{background:var(--acc);color:#fff;border-color:var(--acc)}
#fmenu{position:fixed;z-index:60;width:250px;max-height:420px;display:none;flex-direction:column;gap:6px;padding:10px}
#fmenu.on{display:flex}
#fmenu .fl{overflow:auto;max-height:260px;border:1px solid var(--line);border-radius:8px;padding:4px 6px}
#fmenu label{display:flex;gap:6px;align-items:center;padding:2px;cursor:pointer;font-size:13px}
#fmenu label span{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#fmenu label em{color:var(--mute);font-style:normal;font-size:11px}
#fmenu .frow{display:flex;gap:6px}
#fmenu .frow button{flex:1;padding:5px 8px;font-size:12px}
#clrF{display:none}
#clrF.on{display:inline-block}
tr:hover td{background:#1c2530}
tr.dragging{opacity:.4}
tr.dragmate{opacity:.4}
tr.bestrow td{background:#132617}
tr.chrow td{background:#2b2108}
tr.grph td{background:#1b1636;color:#ddd6fe;padding:6px 10px;border-top:2px solid #4c1d95}
tr.grph button{padding:2px 10px;font-size:12px;margin-inline-start:6px}
tr.hi td{background:#16325c !important;transition:background .3s}
tr.chrow td:first-child{box-shadow:inset -4px 0 0 #f59e0b}
#chbox{display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:#1a1606;border:1px solid #5b4a12;border-radius:10px;padding:8px 12px;margin-bottom:12px}
#chbox input[type=search]{flex:1 1 260px;min-width:0}
.chchip{background:#2b2108;border:1px solid #5b4a12;color:#fcd34d;border-radius:14px;padding:2px 10px;font-size:12px;cursor:pointer}
.chchip i{font-style:normal;margin-inline-start:6px;color:var(--mute)}
.chbtn{background:#4a3208;color:#fcd34d;border:1px solid #92400e;border-radius:6px;padding:2px 8px;font-size:12px;cursor:pointer}
.chlist2 .it{display:flex;gap:8px;align-items:center;padding:5px 4px;border-bottom:1px solid var(--line)}
.chlist2 .it span{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chlist2 .it em{color:var(--mute);font-style:normal;font-size:11px}
.dup{display:inline-block;background:#3b2a12;color:#fcd34d;border-radius:6px;padding:0 5px;font-size:11px;margin-inline-start:4px;direction:ltr}
.best{margin-inline-start:3px}
.viap{display:inline-block;background:#0d3b2e;color:#6ee7b7;border:1px solid #10b981;border-radius:6px;padding:0 5px;font-size:11px;margin-inline-start:4px}
tr.viarow td{background:#0d241c}
tr.drop-into td{box-shadow:inset 0 2px 0 var(--acc)}
.drag{cursor:grab;color:var(--mute);user-select:none;white-space:nowrap}
.drag:active{cursor:grabbing}
.ltr{direction:ltr;unicode-bidi:isolate;font-family:Consolas,"Courier New",monospace;word-break:break-all}
.host{overflow-wrap:anywhere}
.acts{white-space:normal;overflow:visible !important;text-overflow:clip !important;line-height:1.6}
.acts .icon{display:inline-block}
tr.currow td{background:#1e3a5f !important;box-shadow:inset 0 1px 0 var(--acc),inset 0 -1px 0 var(--acc)}
tr.selrow td{background:#16273a}
.acts .ag{display:grid;grid-template-columns:repeat(4,24px);grid-auto-rows:22px;gap:3px;justify-content:start}
.acts .ag .icon{width:24px;height:22px;padding:0;display:flex;align-items:center;justify-content:center;border-radius:5px;background:#1c2530;border:1px solid #2a3644;font-size:12px;line-height:1;color:#cbd5e1}
.acts .ag .icon:hover{background:#2a3644;color:#fff}
.acts .ag .ap{background:#16a34a;border-color:#16a34a;color:#fff;font-size:11px}
.acts .ag .ap:hover{background:#22c55e}
.acts .ag .ad{background:#b91c1c;border-color:#b91c1c;color:#fff;font-weight:700}
.acts .ag .ad:hover{background:#dc2626}
.namein{width:100%;min-width:0;background:#0a0e12;border:1px solid var(--line);color:var(--text);border-radius:6px;padding:5px 7px;font-weight:600}
.namein:hover{border-color:var(--mute)}
.namein:focus{background:#0a0e12;border-color:var(--acc);outline:none}
.datain{width:100%;min-width:0;background:transparent;border:1px solid transparent;color:var(--text);border-radius:6px;padding:4px 6px;font:inherit;font-size:13px}
.datain:hover{border-color:var(--line);background:#0a0e12}
.datain:focus{background:#0a0e12;border-color:var(--acc);outline:none}
td.hostcell{min-width:200px}
/* عرض الأعمدة — المجموع 100% ليتّسع الجدول دون تمرير */
col.c-num{width:3%} col.c-state{width:9%} col.c-host{width:12%} col.c-user{width:10%}
col.c-pass{width:8%} col.c-exp{width:9%} col.c-days{width:6%} col.c-conn{width:6%}
col.c-ping{width:6%} col.c-note{width:7%} col.c-name{width:13%} col.c-act{width:11%}
.b{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600}
.s-active{background:#123d24;color:#86efac}
.s-expired{background:#4a3208;color:#fcd34d}
.s-invalid{background:#4c1414;color:#fca5a5}
.s-offline{background:#3b1d52;color:#d8b4fe}
.s-pending{background:#26313d;color:var(--mute)}
.s-checking{background:#16325c;color:#93c5fd}
.small{color:var(--mute);font-size:12px}
.icon{background:none;padding:1px 3px;color:var(--mute);font-size:14px}
.icon:hover{background:#26313d}
.note{white-space:normal;line-height:1.35;max-height:2.8em;overflow:hidden}
#toast{z-index:800;position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:#26313d;padding:10px 18px;border-radius:8px;opacity:0;transition:opacity .2s;pointer-events:none}
#toast.on{opacity:1}
body.drag main{outline:3px dashed var(--acc);outline-offset:-8px;border-radius:12px}
.ov{position:fixed;inset:0;background:rgba(0,0,0,.72);display:none;align-items:center;justify-content:center;z-index:50;padding:14px}
.ov.on{display:flex}
.modal{background:var(--card);border:1px solid var(--line);border-radius:14px;width:100%;max-width:min(96vw,1800px);max-height:96vh;display:flex;flex-direction:column;overflow:hidden}
.mhead{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.mbody{display:flex;gap:12px;padding:12px;min-height:0;flex:1;overflow:hidden}
.mvid{flex:2;min-width:0;display:flex;flex-direction:column;gap:8px}
.mlist{flex:1;min-width:240px;max-width:clamp(260px,26vw,460px);display:flex;flex-direction:column;gap:8px;min-height:0}
.ov video{width:100%;background:#000;border-radius:8px;aspect-ratio:16/9;max-height:72vh}
.chlist{overflow:auto;border:1px solid var(--line);border-radius:8px;flex:1;min-height:130px}
.chlist{position:relative}
#pvSp{position:relative;width:100%}
.ch{position:absolute;left:0;right:0;height:34px;padding:0 10px;border-bottom:1px solid var(--line);cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-size:13px;display:flex;align-items:center;gap:7px}
.ch:hover{background:#1c2530}
.ch.sel{background:#16325c;color:#93c5fd}
.ch.hi{outline:1px solid var(--acc);outline-offset:-1px}
.ch.hdr{background:#0a0e12;color:var(--mute);font-weight:700;cursor:default}
.ch img{width:22px;height:22px;object-fit:contain;border-radius:4px;background:#0a0e12;flex:0 0 auto}
.ch .tx{overflow:hidden;text-overflow:ellipsis;flex:1}
.ch .rt{color:var(--warn);font-size:11px;flex:0 0 auto}
.row2{display:flex;gap:6px}
.row2 input{flex:1;min-width:0}
.vwrap{position:relative;background:#000;border-radius:8px}
.vwrap:fullscreen video{max-height:100vh;height:100vh;border-radius:0}
body.nfs #pvWrap{position:fixed;inset:0;z-index:100;border-radius:0}
body.nfs #pvVideo{width:100vw;height:100vh;max-height:100vh;border-radius:0}
.vfs{position:absolute;top:8px;left:8px;background:rgba(0,0,0,.55);color:#fff;border:1px solid rgba(255,255,255,.25);border-radius:8px;padding:4px 10px;font-size:18px;line-height:1;cursor:pointer;opacity:.35;transition:opacity .2s;z-index:5}
.vwrap:hover .vfs,.vwrap:fullscreen .vfs,body.nfs .vfs{opacity:1}
.pvstats{position:absolute;top:6px;right:6px;background:rgba(0,0,0,.68);color:#d1fae5;font:11px/1.5 Consolas,monospace;padding:6px 8px;border-radius:6px;display:none;direction:ltr;white-space:pre;pointer-events:none}
.pvstats.on{display:block}
.pvinfo{display:flex;gap:10px;align-items:flex-start;font-size:13px}
.pvinfo img{max-height:130px;border-radius:6px;flex:0 0 auto}
.pvinfo .pt{color:var(--mute);font-size:12px;line-height:1.5;max-height:7.5em;overflow:auto}
.logo{flex:0 0 auto;position:relative;width:44px;height:44px}
.logo svg,.spb svg,#pvLoad svg{position:absolute;inset:0;width:100%;height:100%;display:block}
/* اللوجو المتحرك: كل جزء متحرك طبقة مستقلة، فيبقى سلساً حتى والصفحة مشغولة */
.lgt{transform-origin:71.875% 53.125%}
body.chk .lgt{animation:mospin 1.5s ease-in-out infinite;will-change:transform}
@keyframes mospin{0%,15%{transform:rotate(0)}70%,100%{transform:rotate(360deg)}}
#spl{position:fixed;inset:0;z-index:950;display:grid;place-items:center;background:var(--bg);pointer-events:none;animation:mospl .3s ease 1.5s both}
.nospl #spl{display:none}
.spb{position:relative;width:168px;height:168px;border-radius:22.66%;overflow:hidden;background:#1557F0;direction:ltr}
.spo{position:absolute;inset:0;will-change:transform;animation:moin 1.25s linear .1s both}
.spo i{position:absolute;top:0;bottom:0;left:71.875%;width:250%;background:#1557F0}
@keyframes mospl{to{opacity:0;visibility:hidden}}
@keyframes moin{0%{transform:translateX(-92%);animation-timing-function:cubic-bezier(.45,.05,.3,1)}78%{transform:translateX(3.1%);animation-timing-function:ease-in-out}100%{transform:none}}
#pvLoad{position:absolute;inset:0;display:none;place-items:center;pointer-events:none;z-index:4}
.vwrap.ld #pvLoad{display:grid;animation:mofade .25s ease .25s both}
#pvLoad{direction:ltr}
#pvLoad>div{background:#0b0f14;border-radius:22px;padding:26px 34px;width:clamp(170px,26%,270px);box-sizing:border-box}   /* خلفية معتمة تغطي مؤشر المتصفح الأصلي */
#pvLoad>div>div{position:relative;aspect-ratio:398/204}
#pvLoad svg{overflow:visible;transform-origin:78.4% 57.85%}
.vwrap.ld .ldr{animation:moring 1.4s ease-out infinite}
.vwrap.ld .ldo{animation:mopulse 1.4s ease-in-out infinite}
@keyframes mofade{from{opacity:0}}
@keyframes moring{0%{opacity:.8;transform:scale(1)}80%,100%{opacity:0;transform:scale(1.5)}}
@keyframes mopulse{0%,100%{transform:scale(1)}50%{transform:scale(.9)}}
@media (prefers-reduced-motion:reduce){#spl{display:none}body.chk .lgt,.vwrap.ld .ldr,.vwrap.ld .ldo{animation:none}.ldr{opacity:0}}
.hact{margin-inline-start:auto;display:flex;gap:6px;flex-wrap:wrap}
#upd{display:none;background:#16325c;border:1px solid var(--acc);border-radius:8px;padding:8px 12px;margin:12px 24px 0;color:#bfdbfe}
#upd.on{display:block}
#bulk{display:none;gap:8px;align-items:center;flex-wrap:wrap;background:#16325c;border:1px solid var(--acc);border-radius:10px;padding:8px 12px;margin-bottom:10px}
#bulk.on{display:flex}
#bulk button{padding:6px 12px;font-size:13px}
.typesel{background:#0a0e12;color:var(--mute);border:1px solid var(--line);border-radius:5px;font-size:11px;padding:0 2px;margin-inline-end:4px;max-width:70px}
.chg{display:inline-block;font-size:11px;border-radius:6px;padding:0 5px;margin-top:3px}
.chg.bad{background:#4c1414;color:#fca5a5}.chg.ok{background:#123d24;color:#86efac}.chg.info{background:#16325c;color:#93c5fd}
.q-excellent{background:#123d24;color:#86efac}.q-good{background:#233d17;color:#bef264}.q-weak{background:#4a3208;color:#fcd34d}
.q-none{background:#4c1414;color:#fca5a5}.q-unk{background:#334155;color:#cbd5e1}.q-conf{background:#0f3d2e;color:#6ee7b7;border:1px solid #16a34a}.q-unknown{background:#26313d;color:var(--mute)}
.score{font-weight:700}
.ordin{width:38px;padding:2px 3px;text-align:center;font-size:12px;margin-inline-start:3px;background:#0a0e12;border:1px solid var(--line);border-radius:5px;color:var(--text)}
.ordin:focus{border-color:var(--acc);outline:none}
.adb{cursor:pointer;display:inline-block;background:#4c1414;color:#fecaca;border:1px solid #991b1b;border-radius:6px;padding:0 4px;font-size:11px;margin-inline-end:3px;cursor:help}
.btnrow{display:flex;gap:clamp(4px,.5vw,8px);margin-top:10px;flex-wrap:nowrap}
.btnrow button{flex:1 1 0;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:clamp(6px,.6vw,10px) clamp(4px,.6vw,14px);font-size:clamp(11px,.85vw,14px)}
.optrow{margin-top:8px}
.tagb{display:inline-block;background:#2a2147;color:#c4b5fd;border-radius:6px;padding:0 5px;font-size:11px;margin-inline-start:4px}
.menu{position:absolute;z-index:40;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 10px;display:none;min-width:180px;box-shadow:0 8px 24px rgba(0,0,0,.4)}
.menu.on{display:block}
.mw{position:relative;display:inline-block}
.mlst.on{display:flex;flex-direction:column;gap:5px;min-width:210px}
.mlst button{text-align:start;width:100%}
.lk header .hact,.lk main{visibility:hidden}
#btnMy{background:var(--acc)}
#mySrcRow{flex-wrap:wrap}
#mySrcRow select{flex:1 0 100% !important}
#mySrcRow button{flex:1;padding-inline:6px}
#pkBar{display:flex;flex-direction:column;gap:6px;background:#12202e;border:1px solid var(--acc);border-radius:8px;padding:6px}
#pkBtn.on{background:var(--acc);color:#fff}
.ch .pk{flex:0 0 auto;font-size:16px;line-height:1}
.ch.pkd{background:#17324b}
.ch.nopk{opacity:.45}
.ch .gt{color:var(--mute);max-width:42%;overflow:hidden;text-overflow:ellipsis}
#lnSrc .mgr>span:first-child,#lnRes .mgr .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mgr{display:flex;align-items:center;gap:6px;padding:5px 2px;border-bottom:1px solid var(--line)}
.mgr .opt{flex:1;min-width:0;margin:0}
.mgr input[type=text]{flex:1;min-width:0}
.mgr button{padding:4px 8px}
#myBar{display:flex;flex-direction:column;gap:6px;margin-bottom:6px}
input[type=password]{background:#0b1015;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font-size:14px}
#lkPin{width:100%}
.mlst hr{width:100%;border:0;border-top:1px solid var(--line);margin:2px 0}
#bellm{right:auto;left:0;width:min(380px,86vw);max-height:60vh;overflow:auto;white-space:normal}
#bellm .al{padding:7px 4px;border-bottom:1px solid var(--line);font-size:13px;cursor:pointer}
#bellm .al:hover{background:#1c2530}
#bellN{display:none;background:var(--bad);color:#fff;border-radius:9px;padding:0 6px;font-size:11px;font-weight:700}
#bellN.on{display:inline-block}
.priv [data-f=username]:not(:focus),.priv [data-f=password]:not(:focus),.priv #inp:not(:focus),.priv .sec-t,.priv .pblur label span{filter:blur(6px)}
#btnPriv.on,#proxyChip{background:#1e3a5f;border-color:var(--acc);color:#fff}
#proxyChip{padding:3px 10px;font-size:12px}
.menu label{display:flex;gap:6px;padding:3px 2px;color:var(--text);cursor:pointer}
#toast.act{pointer-events:auto}
#toast .tbtn{margin-inline-start:12px;padding:3px 12px;font-size:13px}
.mgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:8px 12px;margin:10px 0}
.mgrid>div{background:#0a0e12;border:1px solid var(--line);border-radius:8px;padding:6px 10px;overflow-wrap:anywhere}
.mgrid b{display:block;color:var(--mute);font-size:11px;font-weight:600}
.mpad{padding:14px 16px;overflow:auto}
.tbl2{width:100%;font-size:12px;table-layout:auto}
.tbl2 th,.tbl2 td{padding:4px 6px}
.fld{display:flex;flex-direction:column;gap:4px;margin:8px 0}
.fld input[type=text],.fld select{width:100%}
.srow{display:grid;grid-template-columns:1fr 1fr;gap:6px 14px}
.hint{color:var(--mute);font-size:12px}
.modal.sm{max-width:560px}
.tabs{display:flex;gap:4px}
.tab{flex:1;background:#0a0e12;border:1px solid var(--line);color:var(--mute);border-radius:7px;padding:6px 4px;font-size:12px;cursor:pointer;font-weight:600}
.tab.sel{background:var(--acc);color:#fff;border-color:var(--acc)}
.mbody{min-height:0}
#ov .modal{height:96vh}
#ov .mlist .chlist{flex:1;min-height:200px;max-height:none}
body.compact #inCard{display:none}
#uam,#chm,#grpm,#bkm{z-index:60}
@media(min-width:1900px){body{font-size:15px}table{font-size:14px}}
@media(max-width:760px){.mbody{flex-direction:column}.mlist{max-width:none}.ov video{max-height:40vh}}
</style>
</head>
<body>
<script>try{ if(sessionStorage.mospl) document.documentElement.classList.add('nospl'); sessionStorage.mospl = 1; }catch(e){}</script>
<div id="spl" aria-hidden="true"><div class="spb"><svg viewBox="0 0 512 512"><path d="M82 332V180L162 270L242 180V332" fill="none" stroke="#fff" stroke-width="46" stroke-linecap="round" stroke-linejoin="round"/></svg><div class="spo"><i></i><svg viewBox="0 0 512 512"><circle cx="368" cy="272" r="82" fill="#FFC23C"/><path d="M348.2 237.4L408.7 272L348.2 306.6Z" fill="#0B3BC4" stroke="#0B3BC4" stroke-width="10" stroke-linejoin="round"/></svg></div></div></div>
<header>
  <div class="logo" aria-hidden="true"><svg viewBox="0 0 512 512"><rect width="512" height="512" rx="116" fill="#1557F0"/><path d="M82 332V180L162 270L242 180V332" fill="none" stroke="#fff" stroke-width="46" stroke-linecap="round" stroke-linejoin="round"/><circle cx="368" cy="272" r="82" fill="#FFC23C"/></svg><svg viewBox="0 0 512 512" class="lgt"><path d="M348.2 237.4L408.7 272L348.2 306.6Z" fill="#0B3BC4" stroke="#0B3BC4" stroke-width="10" stroke-linejoin="round"/></svg></div>
  <div>
    <h1 class="ltr" style="letter-spacing:.3px">Mo <span style="color:var(--acc)">IPTV</span> Checker</h1>
    <span class="small">فاحص سيرفرات IPTV — يعمل محلياً على جهازك — الإصدار <span class="ltr">__VER__</span></span>
  </div>
  <div class="hact">
    <button class="sec" id="btnCompact" title="إخفاء/إظهار خانة الإدخال لإعطاء الجدول مساحة أكبر">⬍ تكبير الجدول</button>
    <button id="btnMy" title="قنواتك المختارة من كل السيرفرات، مع الانتقال التلقائي لسيرفر آخر عند الانقطاع">📺 قنواتي</button>
    <button class="sec" id="btnLock" style="display:none" title="قفل البرنامج الآن">🔒 قفل</button>
    <button class="sec" id="btnPriv" title="إخفاء أسماء المستخدمين وكلمات المرور عند مشاركة الشاشة">🙈 إخفاء البيانات</button>
    <span style="position:relative"><button class="sec" id="btnBell" title="التنبيهات: اشتراكات تقترب من الانتهاء وسيرفرات توقفت">🔔 <span id="bellN"></span></button><div class="menu" id="bellm"></div></span>
    <button class="sec" id="btnLog" title="سجل التشخيص">🧾 السجل</button>
    <button class="sec" id="btnSet" title="الإعدادات">⚙️ الإعدادات</button>
  </div>
</header>
<div id="upd"></div>
<main>
<div class="card" id="inCard">
  <div class="small" style="margin-bottom:8px">
    الصق السيرفرات هنا بأي شكل وبأي عدد: روابط
    <span class="ltr">M3U</span>
    ، روابط
    <span class="ltr">player_api</span>
    ، روابط القنوات، أو نصوص تحتوي على
    <span class="ltr">Host / User / Pass</span>
    — الأداة تستخرج البيانات وتحذف المكرر تلقائياً.
    <br>📂 ويمكنك أيضاً لصق صورة
    (<span class="ltr">Ctrl+V</span> / <span class="ltr">⌘+V</span>)
    أو سحب صور وملفات (نصية أو PDF أو إكسل) إلى هنا، أو اختيارها من زر «فتح ملف».
  </div>
  <textarea id="inp" spellcheck="false" placeholder="http://example.com:8080/get.php?username=USER&password=PASS&type=m3u_plus

Host: http://example.com:8080
Username: USER
Password: PASS

http://example.com:8080/live/USER/PASS/12345.ts"></textarea>
  <div class="btnrow">
    <button id="btnGo" title="استخراج السيرفرات من النص وفحصها">🔍 استخرج وافحص</button>
    <button class="sec" id="btnExtract" title="استخراج السيرفرات من النص بدون فحص">استخرج</button>
    <button id="btnCheckAll" title="فحص كل السيرفرات في الجدول">✅ افحص الكل</button>
    <button class="danger" id="btnStop" disabled>⏹ إيقاف</button>
    <button class="sec" id="btnFile" title="فتح صور أو ملفات نصية أو PDF أو إكسل أو نسخة iptvnator">📂 فتح ملف</button>
    <input type="file" id="file" accept=".txt,.m3u,.m3u8,.csv,.json,.xlsx,.pdf,application/pdf,image/*" multiple hidden>
    <button class="sec" id="btnPaste" title="لصق محتوى الحافظة في مساحة الإدخال">📋 لصق</button>
    <button class="sec" id="btnClearText" title="مسح النص فقط — الجدول يبقى">🧹 مسح النص</button>
    <button class="sec" id="btnClear" title="مسح كل السيرفرات والنص">🗑 مسح الكل</button>
  </div>
  <input type="checkbox" id="noport" checked hidden><input type="hidden" id="conc" value="8"><input type="hidden" id="tmo" value="15">
  <div class="row optrow">
    <label class="opt"><input type="checkbox" id="retryproxy"> أعد تجربة غير العاملة عبر VPN أمريكي</label>
    <label class="opt" title="يجرّب بث 2-3 قنوات فعلياً ويقيس الجودة (أبطأ)"><input type="checkbox" id="deep"> فحص بث فعلي (عميق)</label>
    <label class="opt"><input type="checkbox" id="countch"> عدّ القنوات</label>
    <button class="sec" id="proxyChip" style="display:none" title="البروكسي العام مفعّل لكل الاتصالات — اضغط لفتح إعداداته">🌐 البروكسي مفعّل</button>
  </div>
  <div class="prog"><div id="bar"></div></div>
  <div class="small" id="msg" style="margin-top:6px">&nbsp;</div>
</div>

<div class="stats" id="stats"></div>

<div class="card" style="margin-top:16px">
  <div id="chbox">
    <b>🔎 بحث في محتوى السيرفرات</b>
    <input type="search" id="chq" placeholder="مثال: bein, بي ان سبورت, Breaking Bad — افصل بين الكلمات بفاصلة">
    <label class="opt"><input type="checkbox" id="chkLive" checked> 📺 قنوات</label>
    <label class="opt"><input type="checkbox" id="chkVod" checked> 🎬 أفلام</label>
    <label class="opt"><input type="checkbox" id="chkSeries" checked> 📂 مسلسلات</label>
    <label class="opt" title="يجرّب تشغيل عنصر مطابق فعلياً للتأكد أنه يبث"><input type="checkbox" id="chVerify"> تأكد من البث</label>
    <button id="btnChSearch">🔎 ابحث</button>
    <button class="sec" id="btnChClear" title="إزالة نتائج البحث في القنوات">✕ مسح</button>
    <span id="chSaved" style="display:flex;gap:6px;flex-wrap:wrap"></span>
  </div>
  <div class="row" style="margin-top:0;margin-bottom:12px">
    <label class="opt">الترتيب
      <select id="sort">
        <option value="orig">يدوي / حسب الإدخال (اسحب للترتيب)</option>
        <option value="daysDesc">الأطول صلاحية أولاً</option>
        <option value="daysAsc">الأقرب انتهاءً أولاً</option>
        <option value="state">حسب الحالة</option>
        <option value="ping">الأسرع استجابة</option>
        <option value="score">الأعلى تقييماً</option>
        <option value="rel">الأكثر ثباتاً</option>
        <option value="chs">الأكثر قنوات مطابقة</option>
      </select>
    </label>
    <input type="search" id="q" placeholder="بحث في السيرفر أو المستخدم..." style="flex:1 1 160px;min-width:0">
    <button class="sec" id="btnReverse" title="عكس الترتيب">⇅</button>
    <span style="flex:1"></span>
    <button class="sec" id="btnAdd">➕ إضافة سيرفر</button>
    <button class="sec" id="btnRecheck">🔁 إعادة فحص غير الشغالة</button>
    <span class="mw"><button class="sec" data-menu="mOut">📤 نسخ وتصدير ▾</button><div class="menu mlst" id="mOut">
      <button class="sec" id="btnCopy">📋 نسخ روابط الشغالة</button>
      <button class="sec" id="btnM3uFile">📃 ملف M3U للشغّالة</button>
      <button class="sec" id="btnCsv">⬇️ تصدير إلى إكسل</button>
      <button class="sec" id="btnIptv">📤 تصدير إلى iptvnator</button>
      <hr><button class="sec" id="btnSave">💾 حفظ مشروع</button>
      <button class="sec" id="btnImport">📁 استيراد مشروع</button></div></span>
    <span class="mw"><button class="sec" data-menu="mCln">🧹 تنظيف ▾</button><div class="menu mlst" id="mCln">
      <button class="sec" id="btnDedup">🔁 حذف المكرر (إبقاء الأفضل)</button>
      <button class="sec" id="btnClean">🧽 المنتهية والمتوقفة منذ مدة...</button></div></span>
    <span style="position:relative"><button class="sec" id="btnCols">🧱 الأعمدة</button><div class="menu" id="colmenu"></div></span>
    <button class="sec" id="clrF" title="إزالة كل فلاتر الأعمدة">🧹 مسح فلاتر الأعمدة</button>
    <input type="file" id="proj" accept=".json,application/json" hidden>
  </div>
  <div id="bulk">
    <b>المحدد: <span id="bulkN">0</span></b>
    <button id="bkCheck">🔁 فحص المحدد</button>
    <span class="mw"><button class="sec" data-menu="mBkOut">📤 تصدير ▾</button><div class="menu mlst" id="mBkOut">
      <button class="sec" id="bkLinks">📋 نسخ الروابط</button>
      <button class="sec" id="bkM3u">📃 ملف M3U</button>
      <button class="sec" id="bkXlsx">⬇️ إكسل</button>
      <button class="sec" id="bkIptv">📤 iptvnator</button></div></span>
    <span class="mw"><button class="sec" data-menu="mBkTag">🏷️ العلامات ▾</button><div class="menu mlst" id="mBkTag">
      <button class="sec" id="bkOk" title="علامة يدوية أن بث السيرفر يعمل، ولا يغيّرها الفحص — اضغط مرة أخرى لإلغائها">✅ مؤكد أنه يعمل</button>
      <hr><button class="sec" id="bkAddAdult">🔞 إضافة علامة</button>
      <button class="sec" id="bkUnAdult">🔞 إزالة علامة</button>
      <button class="sec" id="bkAutoAdult" title="إلغاء العلامة اليدوية وإعادة فحص محتوى الكبار تلقائياً">🔞 فحص تلقائي</button>
      <hr><button class="sec" id="bkVpnOn">🛡️ إضافة VPN</button>
      <button class="sec" id="bkVpnOff">🛡️ إزالة VPN</button></div></span>
    <button class="sec" id="bkUa">🪪 هوية المشغّل</button>
    <button class="danger" id="bkDel">🗑 حذف المحدد</button>
    <button class="sec" id="bkClear">إلغاء التحديد</button>
  </div>
  <div class="tw">
    <table>
      <colgroup id="cg"></colgroup>
      <thead><tr id="hr"></tr></thead>
      <tbody id="tb"></tbody>
    </table>
  </div>
  <div class="small" id="empty" style="padding:24px;text-align:center">لا توجد سيرفرات بعد — الصق القائمة بالأعلى واضغط «استخراج وفحص».</div>
</div>
</main>
<div id="toast"></div>

<div class="ov" id="ov">
  <div class="modal">
    <div class="mhead">
      <b>▶️ تشغيل ومعاينة</b>
      <select id="pvSrv" title="تبديل السيرفر مع بقاء البحث والقسم" style="max-width:190px"></select>
      <span class="small ltr sec-t" id="pvHost" style="flex:1;overflow:hidden;text-overflow:ellipsis;min-width:60px"></span>
      <button class="sec" id="pvFav" title="إضافة/إزالة من المفضلة">☆</button>
      <button class="sec" id="pvMyAdd" title="أضف القناة إلى «قنواتي»، وستبحث الأداة عنها في بقية سيرفراتك">＋ قنواتي</button>
      <button class="sec" id="pvTx" title="تحويل لحظي عبر ffmpeg (للترميزات غير المدعومة)">🎞 تحويل</button>
      <button class="sec" id="pvPip" title="صورة داخل صورة">PiP</button>
      <button class="sec" id="pvFs" title="ملء الشاشة (F)">⛶</button>
      <button class="sec" id="pvSt" title="معلومات البث الحية">ℹ️</button>
      <button class="sec" id="pvExt" title="فتح رابط القناة في مشغل خارجي">فتح خارجياً</button>
      <button class="sec" id="pvCopy">نسخ الرابط</button>
      <button class="danger" id="pvClose">إغلاق ✕</button>
    </div>
    <div class="mbody">
      <div class="mvid">
        <div class="vwrap" id="pvWrap">
          <video id="pvVideo" controls autoplay playsinline></video>
          <div id="pvLoad" aria-hidden="true"><div><div><svg viewBox="56 154 398 204" class="ldr"><circle cx="368" cy="272" r="82" fill="none" stroke="#FFC23C" stroke-width="12"/></svg><svg viewBox="56 154 398 204"><path d="M82 332V180L162 270L242 180V332" fill="none" stroke="#fff" stroke-width="46" stroke-linecap="round" stroke-linejoin="round"/></svg><svg viewBox="56 154 398 204" class="ldo"><circle cx="368" cy="272" r="82" fill="#FFC23C"/><path d="M348.2 237.4L408.7 272L348.2 306.6Z" fill="#0B3BC4" stroke="#0B3BC4" stroke-width="10" stroke-linejoin="round"/></svg></div></div></div>
          <div class="pvstats" id="pvStats"></div>
          <button class="vfs" id="pvFs2" title="ملء الشاشة (أو اضغط على الفيديو مرتين)">⛶</button>
        </div>
        <div class="small" id="pvMsg">اختر قناة من القائمة لبدء التشغيل. (↑↓ تبديل، مسافة إيقاف، F ملء الشاشة، M كتم، أرقام للقفز)</div>
        <div class="pvinfo" id="pvInfo"></div>
      </div>
      <div class="mlist">
        <div class="tabs" id="pvTabs">
          <button class="tab" data-k="my" style="display:none">📺 قنواتي</button>
          <button class="tab sel" data-k="live">📺 مباشر</button>
          <button class="tab" data-k="vod">🎬 أفلام</button>
          <button class="tab" data-k="series">📂 مسلسلات</button>
          <button class="tab" data-k="fav">⭐</button>
          <button class="tab" data-k="recent">🕘</button>
          <button class="tab" data-k="all" title="بحث شامل في القنوات والأفلام والمسلسلات">🔎 الكل</button>
          <button class="tab" data-k="res" title="نتائج البحث في محتوى السيرفرات">📋 النتائج</button>
        </div>
        <div id="myBar" style="display:none">
          <div class="row2"><input type="text" id="myNew" placeholder="أضف قنوات: beIN Sports 1، MBC 1"><button id="myAdd" title="بحث في كل السيرفرات الشغالة">➕</button></div>
          <button class="sec" id="myPick" title="افتح قائمة سيرفر وحدد منها عدة قنوات دفعة واحدة">📂 اختيار عدة قنوات من قائمة سيرفر</button>
          <div class="row2" id="mySrcRow" style="display:none"><select id="mySrc" title="السيرفر المستخدم لهذه القناة — يمكنك التبديل يدوياً" style="flex:1;min-width:0"></select><button class="sec" id="myLnk" title="مصادر هذه القناة: ربط اسم مختلف، أو فصل مصدر خاطئ">🔗</button><button class="sec" id="myTag" title="مجموعات هذه القناة">🏷️</button><button class="sec" id="myUp" title="للأعلى">▲</button><button class="sec" id="myDn" title="للأسفل">▼</button><button class="danger" id="myDel" title="حذف من قنواتي">✕</button></div>
          <div class="small" id="myMsg"></div>
        </div>
        <button class="sec" id="pvBack" style="display:none">↪ رجوع لقائمة المسلسلات</button>
        <div class="row2"><input type="search" id="pvQ" placeholder="ابحث..."><button class="sec" id="pvRefresh" title="إعادة جلب القوائم من السيرفر">🔄</button><button class="sec" id="pvGroups" title="إظهار / إخفاء المجموعات">👁</button><button class="sec" id="myGrp" style="display:none" title="إدارة مجموعات قنواتي">🏷️</button><button class="sec" id="pkBtn" title="تحديد عدة قنوات">☑</button></div>
        <div id="pkBar" style="display:none">
          <div class="row2"><button class="sec" id="pkAll" style="flex:1"></button><button class="sec" id="pkOff">إلغاء</button></div>
          <div class="row2"><button id="pkAdd" style="flex:1"></button><button class="danger" id="pkDel" title="حذف المحدد من قنواتي">🗑</button></div>
        </div>
        <select id="pvCat"><option value="">كل التصنيفات</option></select>
        <div class="chlist" id="pvChs"><div id="pvSp"></div></div>
        <div class="small" id="pvEmpty"></div>
      </div>
    </div>
  </div>
</div>

<div class="menu" id="fmenu"></div>

<div class="ov" id="lnk" style="z-index:350"><div class="modal sm" style="max-width:640px">
  <div class="mhead"><b id="lnT"></b><span style="flex:1"></span><button class="danger" id="lnClose">إغلاق ✕</button></div>
  <div class="mpad">
    <b>المصادر الحالية</b> <span class="small">— افصل ما ليس القناة نفسها، ولن يعود بعد التحديث</span>
    <div id="lnSrc" style="max-height:24vh;overflow:auto;margin:6px 0"></div>
    <div id="lnAlt" class="row" style="margin:4px 0"></div>
    <hr style="border-color:var(--line)">
    <b>أسماء أخرى للقناة نفسها</b> <span class="small">— حدد ما يطابق قناتك</span>
    <div class="row2" style="margin-top:6px"><input type="text" id="lnQ" placeholder="اكتب جزءاً من الاسم كما يظهر في السيرفر"><button class="sec" id="lnGo">🔎 بحث</button></div>
    <div class="small" id="lnMsg" style="min-height:18px;margin-top:4px"></div>
    <div id="lnRes" style="max-height:30vh;overflow:auto"></div>
    <div class="row"><button id="lnSave" disabled>🔗 ربط المحدد</button></div>
  </div>
</div></div>

<div class="ov" id="mgm" style="z-index:350"><div class="modal sm" style="max-width:460px">
  <div class="mhead"><b id="mgT"></b><span style="flex:1"></span><button class="danger" id="mgClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="hint" id="mgHint" style="margin-top:0"></div>
    <div id="mgList" style="max-height:44vh;overflow:auto;margin:8px 0"></div>
    <div class="row2"><input type="text" id="mgNew" maxlength="60" placeholder="اسم مجموعة جديدة: رياضة، أخبار، أطفال"><button class="sec" id="mgAdd">➕ إنشاء</button></div>
    <div class="row"><button id="mgSave"></button></div>
  </div>
</div></div>

<div class="ov" id="qrm" style="z-index:350"><div class="modal sm" style="max-width:460px">
  <div class="mhead"><b>📱 إرسال إلى الجوال</b><span style="flex:1"></span><button class="danger" id="qrClose">إغلاق ✕</button></div>
  <div class="mpad" style="text-align:center">
    <select id="qrKind" style="width:100%"></select>
    <div id="qrBox" style="background:#fff;border-radius:10px;padding:14px;margin:12px auto;max-width:340px"></div>
    <div class="hint" style="text-align:start">صوّر الرمز بكاميرا الجوال أو التلفاز، ثم انسخ النص إلى تطبيق المشاهدة. الرمز يحتوي بيانات الاشتراك كاملة، فلا تعرضه أمام الآخرين.</div>
  </div>
</div></div>

<div class="ov" id="lockm" style="z-index:900"><div class="modal sm" style="max-width:420px">
  <div class="mhead"><b>🔒 البيانات مقفلة</b></div>
  <div class="mpad">
    <div class="fld"><label>اكتب الرقم السري لفتح قائمتك</label><input type="password" id="lkPin" autocomplete="off"></div>
    <div class="small" id="lkMsg" style="min-height:20px;color:var(--warn)"></div>
    <div class="row"><button id="lkGo">فتح</button><button class="sec" id="lkForgot">نسيت الرقم</button></div>
  </div>
</div></div>

<div class="ov" id="clnm"><div class="modal sm">
  <div class="mhead"><b>🧽 تنظيف مقترح</b><span style="flex:1"></span><button class="danger" id="clnClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="row" style="margin-top:0"><label class="opt">اقترح المنتهي منذ <input type="number" id="clnExp" min="0" max="365" value="3" style="width:64px"> أيام أو أكثر</label>
      <label class="opt">والمتوقف منذ <input type="number" id="clnOff" min="0" max="365" value="3" style="width:64px"> أيام أو أكثر</label></div>
    <div class="hint">لا يُحذف شيء قبل موافقتك، ويمكن التراجع بعد الحذف. السيرفرات المؤكدة يدوياً لا تُقترح.</div>
    <div id="clnList" style="max-height:46vh;overflow:auto;margin-top:8px"></div>
    <div class="row"><button class="danger" id="clnGo">🗑 حذف المحدد</button><span class="small" id="clnN"></span></div>
  </div>
</div></div>

<div class="ov" id="bkm"><div class="modal sm">
  <div class="mhead"><b>🕘 استعادة جلسة سابقة</b><span style="flex:1"></span><button class="danger" id="bkmClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="hint">يحفظ البرنامج تلقائياً آخر 10 نسخ من قائمتك: كل 10 دقائق، وقبل أي حذف أو مسح. الاستعادة تستبدل القائمة الحالية (ويمكن التراجع).</div>
    <table class="tbl2" id="bkmTb" style="margin-top:8px"></table>
  </div>
</div></div>
<div class="menu" id="ctxm" style="position:fixed;min-width:150px;z-index:400"></div>

<div class="ov" id="grpm"><div class="modal sm" style="max-width:560px">
  <div class="mhead"><b>👁 إظهار / إخفاء المجموعات</b><span class="small" id="grpKind" style="flex:1"></span><button class="danger" id="grpClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="tabs" id="grpTabs" style="margin-bottom:8px">
      <button class="tab" data-k="live">📺 القنوات</button><button class="tab" data-k="vod">🎬 الأفلام</button><button class="tab" data-k="series">📂 المسلسلات</button>
    </div>
    <div class="row2"><input type="search" id="grpQ" placeholder="ابحث في المجموعات..."><button class="sec" id="grpAll">إظهار الكل</button><button class="sec" id="grpNone">إخفاء الكل</button></div>
    <div class="small" id="grpInfo" style="margin:6px 0"></div>
    <div class="chlist2" id="grpList" style="max-height:52vh;overflow:auto"></div>
    <div class="row"><button id="grpSave">حفظ</button><span class="hint">تُحفظ لهذا السيرفر، وتُصدَّر إلى iptvnator.</span></div>
  </div>
</div></div>

<div class="ov" id="uam"><div class="modal sm">
  <div class="mhead"><b>🪪 هوية المشغّل (User-Agent)</b><span class="small" id="uamFor" style="flex:1"></span><button class="danger" id="uamClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="hint">بعض السيرفرات ترفض الاتصال إلا من مشغّلات معيّنة. اختر الهوية التي يتصل بها البرنامج بهذا السيرفر في الفحص والمشغّل وجلب القنوات.</div>
    <div class="fld"><label>الهوية</label><select id="uaSel">
      <option value="">تلقائي (الافتراضي — يجرّب أكثر من هوية)</option>
      <option value="VLC/3.0.20 LibVLC/3.0.20">VLC</option>
      <option value="IPTVSmartersPro">IPTV Smarters Pro</option>
      <option value="TiviMate/4.7.0 (Android 11)">TiviMate</option>
      <option value="OTT Navigator/1.6.9.4 (Linux;Android 11)">OTT Navigator</option>
      <option value="Kodi/20.2 (Windows NT 10.0; Win64; x64) App_Bitness/64 Version/20.2">Kodi</option>
      <option value="Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 (KHTML, like Gecko) MAG200 stbapp ver: 2 rev: 250 Safari/533.3">MAG (جهاز ستالكر)</option>
      <option value="okhttp/4.9.0">okhttp (تطبيقات أندرويد)</option>
      <option value="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36">Chrome</option>
      <option value="__custom">مخصص...</option>
    </select></div>
    <div class="fld" id="uaCustomRow"><label>النص المخصص</label><input type="text" id="uaCustom" class="ltr" placeholder="MyPlayer/1.0"></div>
    <div class="row" style="margin:6px 0"><button class="sec" id="uaDetect">🔎 اكتشف الهوية المناسبة تلقائياً</button><span class="small" id="uaDetMsg"></span></div>
    <div id="uaRes"></div>
    <label class="opt"><input type="checkbox" id="uaRecheck" checked> أعد الفحص بعد الحفظ</label>
    <div class="row"><button id="uaSave">حفظ</button></div>
  </div>
</div></div>

<div class="ov" id="chm"><div class="modal sm" style="max-width:640px">
  <div class="mhead"><b>📺 القنوات المطابقة</b><span class="small ltr" id="chmHost" style="flex:1;overflow:hidden;text-overflow:ellipsis"></span><button class="danger" id="chmClose">إغلاق ✕</button></div>
  <div class="mpad"><div class="small" id="chmInfo"></div><input type="search" id="chmQ" placeholder="تصفية..." style="width:100%;margin:8px 0"><div class="chlist2" id="chmList"></div></div>
</div></div>

<div class="ov" id="dt"><div class="modal sm" style="max-width:760px">
  <div class="mhead"><b>🔍 تفاصيل السيرفر</b><span class="small ltr" id="dtHost" style="flex:1;overflow:hidden;text-overflow:ellipsis"></span><button class="danger" id="dtClose">إغلاق ✕</button></div>
  <div class="mpad" id="dtBody"></div>
</div></div>

<div class="ov" id="ad"><div class="modal sm">
  <div class="mhead"><b>➕ إضافة سيرفر يدوياً</b><span style="flex:1"></span><button class="danger" id="adClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="fld"><label>النوع</label><select id="adType"><option value="xtream">Xtream (عنوان + مستخدم + كلمة مرور)</option><option value="stalker">Stalker / MAC</option><option value="m3u">رابط M3U</option></select></div>
    <div class="fld"><label id="adL1">عنوان السيرفر</label><input type="text" id="adHost" class="ltr" placeholder="http://example.com:8080"></div>
    <div class="fld" id="adRow2"><label id="adL2">اسم المستخدم</label><input type="text" id="adUser" class="ltr"></div>
    <div class="fld" id="adRow3"><label>كلمة المرور</label><input type="text" id="adPass" class="ltr"></div>
    <div class="fld"><label>الاسم في iptvnator (اختياري)</label><input type="text" id="adName"></div>
    <div class="row"><button id="adGo">إضافة وفحص</button></div>
  </div>
</div></div>

<div class="ov" id="st"><div class="modal sm">
  <div class="mhead"><b>⚙️ الإعدادات</b><span style="flex:1"></span><button class="danger" id="stClose">إغلاق ✕</button></div>
  <div class="mpad">
    <div class="srow">
      <div class="fld"><label>المهلة بالثواني</label><input type="number" id="sTmo" min="3" max="120"></div>
      <div class="fld"><label>عدد الفحوص المتزامنة</label><input type="number" id="sConc" min="1" max="50"></div>
      <div class="fld"><label>حد الفحوص لكل نطاق (حماية من الحظر)</label><input type="number" id="sDom" min="1" max="10"></div>
      <div class="fld"><label>فحص دوري تلقائي كل (ساعات، 0 = متوقف)</label><input type="number" id="sAuto" min="0" max="168"></div>
    </div>
    <label class="opt"><input type="checkbox" id="sDeep"> تفعيل الفحص العميق افتراضياً</label>
    <div class="fld"><label>قنوات اختبار الفحص العميق (أسماء مفصولة بفاصلة، والباقي عشوائي)</label><input type="text" id="sTestCh" placeholder="beIN Sports 1، MBC 1، SSC 1"></div>
    <label class="opt"><input type="checkbox" id="sCount"> تفعيل عدّ القنوات افتراضياً</label>
    <label class="opt"><input type="checkbox" id="sNoport"> تجاهل المنفذ (بعد :) عند حذف المكرر</label>
    <label class="opt"><input type="checkbox" id="sUaAuto"> عند رفض السيرفر للاتصال: جرّب هويات مشغّل أخرى تلقائياً واحفظ الناجحة</label>
    <label class="opt"><input type="checkbox" id="sAdult"> تمييز السيرفرات التي تحتوي محتوى للكبار 🔞 (يفحص أسماء التصنيفات بعد كل فحص)</label>
    <label class="opt"><input type="checkbox" id="sUpd"> التحقق من وجود تحديثات عند التشغيل</label>
    <div class="row"><label class="opt"><input type="checkbox" id="sNotify"> 🔔 إشعارات: توقف سيرفر كان يعمل، واقتراب انتهاء الاشتراك</label>
      <label class="opt">قبل الانتهاء بـ <input type="number" id="sNotDays" min="1" max="60" style="width:64px"> أيام</label>
      <button class="sec" id="sNotTest">تجربة الإشعار</button></div>
    <div class="hint">تنبيه التوقف يعتمد على «الفحص الدوري» أعلاه، والبرنامج يجب أن يبقى مفتوحاً (يمكن تصغيره).</div>
    <hr style="border-color:var(--line)">
    <b id="secProxy">🌐 بروكسي لتجاوز الحجب (اختياري)</b>
    <div class="hint">يُطبَّق فوراً على كل اتصالات البرنامج، ولا يحتاج زر «حفظ».</div>
    <div class="row">
    <input type="text" id="proxy" class="ltr" placeholder="http://host:port أو socks5://host:port" style="flex:1 1 180px;min-width:0">
    <button class="sec" id="btnProxy">تفعيل واختبار</button>
    <select id="proxyCC" title="الدولة المفضّلة للبروكسي التلقائي">
      <option value="any">أي دولة</option>
      <option value="eg">مصر</option>
      <option value="sa">السعودية</option>
      <option value="us">أمريكا</option>
      <option value="gb">بريطانيا</option>
      <option value="de">ألمانيا</option>
      <option value="nl">هولندا</option>
      <option value="fr">فرنسا</option>
    </select>
    <button class="sec" id="btnAuto">🔎 ابحث تلقائياً</button>
    <button class="sec" id="btnProxyOff">إيقاف</button>
    <span class="small" id="proxyMsg" style="flex-basis:100%"></span>
    </div>
    <hr style="border-color:var(--line)">
    <div class="srow">
      <div class="fld"><label>المشغّل الخارجي</label><select id="sPlayer"><option value="auto">تلقائي (VLC ثم الافتراضي)</option><option value="vlc">VLC</option><option value="mpv">mpv</option><option value="iina">IINA (ماك)</option><option value="potplayer">PotPlayer (ويندوز)</option><option value="custom">مسار مخصص</option></select></div>
      <div class="fld"><label>مسار المشغّل المخصص</label><input type="text" id="sPlayerPath" class="ltr"></div>
    </div>
    <div class="fld"><label>محرك نافذة البرنامج (يُطبَّق عند إعادة فتح البرنامج)</label><select id="sEngine">
      <option value="auto">تلقائي (نافذة مستقلة إن توفرت، وإلا كروم)</option>
      <option value="webview">نافذة مستقلة — محرك سفاري على ماك / إيدج على ويندوز</option>
      <option value="chrome">نافذة كروم / إيدج (تدعم ملفات MKV أكثر، أيقونتها أيقونة كروم)</option>
      <option value="browser">المتصفح العادي (تبويب في متصفحك الافتراضي)</option>
    </select></div>
    <label class="opt"><input type="checkbox" id="sDirect"> أرسل الرابط المباشر للسيرفر للمشغّل الخارجي (بدل الوسيط المحلي) عند عدم استخدام VPN</label>
    <div class="fld"><label>مسار ffmpeg (اختياري — يُكتشف تلقائياً)</label><input type="text" id="sFfmpeg" class="ltr" placeholder="/opt/homebrew/bin/ffmpeg"></div>
    <label class="opt"><input type="checkbox" id="sSwitch"> 🔀 الانتقال التلقائي لسيرفر آخر إذا علّقت القناة (عند التشغيل من قائمة أي سيرفر)</label>
    <div class="hint">يبدأ بعد 10 ثوانٍ من المشاهدة، حتى لا يخفي عنك عطل السيرفر وأنت تجرّبه. «قنواتي» تنتقل دائماً ولا تتأثر بهذا الخيار.</div>
    <label class="opt"><input type="checkbox" id="sGpu"> تسريع التحويل بكرت الشاشة إن كان مدعوماً (يخفف الحمل عن المعالج)</label>
    <div class="hint" id="sCaps"></div>
    <hr style="border-color:var(--line)">
    <b>🔒 قفل البيانات برقم سري</b>
    <div class="hint">يشفّر السيرفرات والنسخ الاحتياطية والسجل على هذا الجهاز، ويُطلب الرقم عند كل فتح. إذا نسيت الرقم فلا يمكن استعادة القائمة، فاحتفظ بنسخة «حفظ مشروع» في مكان آمن. الأفضل 6 خانات أو أكثر.</div>
    <div class="row"><input type="password" id="sPin" placeholder="الرقم السري" autocomplete="new-password" style="width:150px"><input type="password" id="sPin2" placeholder="أعد كتابته" autocomplete="new-password" style="width:150px"><button class="sec" id="sLockGo">تفعيل القفل</button><span class="small" id="sLockMsg"></span></div>
    <hr style="border-color:var(--line)">
    <div class="hint ltr" id="sDir" style="margin-top:6px"></div>
    <div class="row"><button class="sec" id="sUpdNow">🔄 التحقق من التحديثات الآن</button><button class="sec" id="sRestore">🕘 استعادة جلسة سابقة</button></div>
    <div class="row"><button id="sSave">حفظ</button></div>
  </div>
</div></div>

<div class="ov" id="lg"><div class="modal">
  <div class="mhead"><b>🧾 سجل التشخيص</b><span class="small">(بدون كلمات مرور)</span><span style="flex:1"></span>
    <button class="sec" id="lgRefresh">🔄 تحديث</button><button class="sec" id="lgCopy">📋 نسخ</button><button class="sec" id="lgClear">🧹 مسح</button><button class="danger" id="lgClose">إغلاق ✕</button></div>
  <div class="mpad"><table class="tbl2 ltr" id="lgTb"></table></div>
</div></div>

<script>
const $ = s => document.querySelector(s);
const ST = {
  pending:['في الانتظار','s-pending'], checking:['جاري الفحص…','s-checking'],
  active:['يعمل ✅','s-active'], active_m3u:['يعمل (بدون تاريخ)','s-active'],
  expired:['منتهي ⌛','s-expired'], invalid:['بيانات خاطئة','s-invalid'],
  blocked:['محظور / معطّل','s-invalid'], offline:['لا يستجيب ❌','s-offline'], error:['خطأ','s-offline']
};
const FILTERS = [['all','الإجمالي'],['ok','يعمل'],['expired','منتهي'],['bad','بيانات خاطئة / محظور'],['offline','لا يستجيب / خطأ'],['pending','لم يُفحص'],['viaproxy','🛡️ VPN'],['soon7','ينتهي ≤ 7 أيام'],['soon30','ينتهي ≤ 30 يوماً'],['chmatch','📺 يحتوي القنوات المطلوبة'],['adult','🔞 يحتوي محتوى للكبار'],['dups','🔁 السيرفرات المتشابهة']];
const ORDER = {active:0,active_m3u:1,expired:2,blocked:3,invalid:4,offline:5,error:6,checking:7,pending:8};
let rows = [], seq = 0, stop = false, running = false, filter = 'all', renderQueued = false;
let SET = {per_domain:2, ffmpeg_path:'', ext_player:'auto', ext_player_path:'', ext_direct:false, updates:true, auto_hours:0, deep_default:false, count_default:false, timeout:15, conc:8};
let CAPS = {};
let UI = {hidden:['conn','msg'], vol:1, favs:{}, recents:{}, resume:{}, lastAuto:0, chTerms:[], chq:''};
const COLS = [
  ['sel','☑',34,false],['n','#',76,false],['st','الحالة',106,false],['host','السيرفر',170,false],['user','المستخدم',90,true],['pass','كلمة المرور',90,true],
  ['exp','الانتهاء',96,true],['days','الأيام',88,true],['conn','الاتصالات',80,true],['ping','الاستجابة',90,true],['q','الجودة',88,true],['rel','الثبات',74,true],['score','التقييم',78,true],
  ['chs','القنوات المطابقة',110,true],['note','وسوم / ملاحظة',90,true],['msg','ملاحظات الفحص',110,true],['name','الاسم في iptvnator',100,true],['acts','',124,false]
];
const COLNAME = {chs:'القنوات المطابقة',user:'المستخدم',pass:'كلمة المرور',exp:'تاريخ الانتهاء',days:'الأيام المتبقية',conn:'الاتصالات',ping:'الاستجابة',q:'جودة البث',rel:'نسبة الثبات',score:'التقييم',note:'وسوم / ملاحظة',msg:'ملاحظات الفحص',name:'الاسم في iptvnator'};
const hasCh = () => rows.some(r => r.chs);
const shownCols = () => COLS.filter(c => !(c[3] && UI.hidden.includes(c[0])) && !(c[0]==='chs' && !hasCh()));

const vpnShown = r => r.vpnMark===true || (!!r.viaProxy && r.vpnMark!==false);
const grp = s => (s==='active'||s==='active_m3u')?'ok':s==='expired'?'expired':(s==='invalid'||s==='blocked')?'bad':(s==='offline'||s==='error')?'offline':'pending';
function defaultName(host){
  let h = String(host||'').replace(/^https?:\/\//i,'').replace(/\/.*$/,'').replace(/:\d+$/,'');
  if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) h = h.replace(/\.[a-z]{2,}$/i,'');
  return h;
}
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const hasPort = h => /:\d+\/?$/.test(String(h||''));
const stripPort = h => String(h||'').toLowerCase().replace(/\/+$/,'').replace(/:\d+$/,'');
function keyHost(h){ try{ return (document.getElementById('noport') && document.getElementById('noport').checked) ? stripPort(h) : String(h||'').toLowerCase().replace(/\/+$/,''); }catch(e){ return stripPort(h); } }
const keyWith = (a, hf) => {
  if(a.type==='stalker') return 'stalker|'+hf(a.portal||a.host)+'|'+String(a.mac||a.username||'').toUpperCase();
  if(a.type==='m3u') return 'm3u|'+String(a.m3uurl||a.host||'').toLowerCase().replace(/\/+$/,'');
  return hf(a.host)+'|'+(a.username||'')+'|'+(a.password||'');
};
const key = a => keyWith(a, keyHost);
const fullHost = h => String(h||'').toLowerCase().replace(/\/+$/,'');
const favKey = r => keyWith(r, fullHost);                       // مفتاح المفضلة ثابت: لا يتأثر بخيار «تجاهل المنفذ»
function moveFavKey(ok, nk, copy){
  if(ok===nk) return;
  ['favs','recents'].forEach(n => { const o = UI[n]; if(o && o[ok] && !o[nk]){ o[nk] = copy ? JSON.parse(JSON.stringify(o[ok])) : o[ok]; if(!copy) delete o[ok]; } });
  const R = UI.resume||{}; Object.keys(R).forEach(k => { if(k.startsWith(ok+'|')){ const n = nk+k.slice(ok.length); if(!(n in R)) R[n] = R[k]; if(!copy) delete R[k]; } });
}
function migrateFavs(r){                                        // مفضلة محفوظة من إصدارات سابقة بلا منفذ
  const nk = favKey(r), ok = keyWith(r, stripPort);
  moveFavKey(ok, nk, rows.some(x => x!==r && keyWith(x, stripPort)===ok && favKey(x)!==nk));
}
// العنوان الذي نجح فعلاً في آخر فحص (مثلاً https بدل http) — يستخدمه المشغّل وكل الأدوات
const hostOf = r => {
  const b = typeof r.base==='string' ? r.base : '';
  if((r.type||'xtream')!=='xtream' || !b || b===r.host) return r.host;
  try{ return new URL(b).hostname===new URL(r.host).hostname ? b.replace(/\/+$/,'') : r.host; }catch(e){ return r.host; }
};
// جودة البث المعروضة: تأكيد المستخدم أولاً ثم نتيجة الفحص
const qOf = r => (r.qOk===true && ['ok','pending'].includes(grp(r.state))) ? 'confirmed' : r.quality;
const msg = t => $('#msg').textContent = t || ' ';
function toast(t, label, fn, ms){
  const el=$('#toast'); el.textContent=t; el.classList.add('on');
  el.classList.toggle('act', !!fn);
  if(fn){ const b=document.createElement('button'); b.className='tbtn'; b.textContent=label; b.onclick=()=>{ el.classList.remove('on'); fn(); }; el.appendChild(b); }
  clearTimeout(toast._t); toast._t=setTimeout(()=>el.classList.remove('on'), ms || (fn ? 9000 : 1800));
}
// طلبات الفحص تُلغى فوراً عند الضغط على «إيقاف» بدل انتظار انتهاء مهلتها
let runCtl = new AbortController();
const ABORTABLE = new Set(['/api/check','/api/ua_detect','/api/adult','/api/deep','/api/chsearch','/api/find_proxies']);
async function api(path, body){
  const opt = {method:'POST', headers:{'Content-Type':'application/json','X-IPTV-Checker':'1'}, body:JSON.stringify(body||{})};
  if(ABORTABLE.has(path)){ if(stop && running) throw new Error('أُوقف'); opt.signal = runCtl.signal; }
  const r = await fetch(path, opt);
  if(!r.ok) throw new Error('HTTP '+r.status);
  return r.json();
}
// قناة تعمل الآن من هذا السيرفر؟ الفحص العميق يفتح اتصالاً ثانياً وقد يقطع المشاهدة
const watching = r => { if(!(pv && pv.cur && (pv.started || pv.recovering) && !pv.parked)) return false; const c = px(pv.cur).r; return !r || c===r || (hostOf(c)===hostOf(r) && c.username===r.username); };
const proxyOf = r => (r && r.viaProxy && r.proxyUsed) ? r.proxyUsed : '';
const tnum = n => (n==null||n==='') ? '—' : Number(n).toLocaleString('en-US');

function daysTxt(r){
  if(r.unlimited) return '<span style="color:var(--ok)">غير محدود ∞</span>';
  if(r.days_left == null) return '—';
  const d = toNum(r.days_left); if(d == null) return '—';
  if(d < 0) return `<span style="color:var(--bad)">انتهى منذ ${-d} يوم</span>`;
  if(d === 0) return '<span style="color:var(--warn)">ينتهي اليوم</span>';
  return `<span style="color:${d<=7?'var(--warn)':'var(--ok)'}">${d} يوم</span>`;
}

// تقييم السيرفر من 100: صلاحية + استجابة + اتصالات + جودة البث الفعلي
function scoreOf(r){
  if(grp(r.state)!=='ok') return null;
  let s = 40;
  s += r.unlimited ? 25 : (r.days_left!=null ? Math.max(0, Math.min(25, Math.round(r.days_left*25/180))) : 8);
  if(r.ping_ms!=null) s += r.ping_ms<400 ? 10 : r.ping_ms<1000 ? 5 : 0;
  if(r.max_cons!=null){ if(r.max_cons>=2) s += 5; if((r.max_cons - (r.active_cons||0))>0) s += 5; }
  if(r.channels) s += 5;
  const q = qOf(r);
  if(q==='excellent') s += 15; else if(q==='good' || q==='confirmed') s += 8; else if(q==='none') s -= 30;
  const rl = relOf(r); if(rl!=null && r.rel.n >= 5) s -= Math.round((100-rl)*0.4);      // المتقطع أقل تقييماً ولو كان يعمل الآن
  return Math.max(0, Math.min(100, s));
}
// نسبة الثبات من سجل الفحوص السابقة (تحتاج 3 فحوص على الأقل)
const relOf = r => { const x = r.rel; return x && x.n >= 3 ? Math.round(x.ok*100/x.n) : null; };
const QL = {confirmed:['مؤكد ✓','q-conf'], excellent:['ممتازة','q-excellent'], good:['جيدة','q-good'], weak:['ضعيفة','q-weak'], none:['لا بث','q-none'], unknown:['غير محدد','q-unk']};
function changeBadge(r){
  const p = r.prev; if(!p) return '';
  const was = grp(p.s), now = grp(r.state), out = [];
  if(was==='ok' && now!=='ok' && now!=='pending') out.push('<span class="chg bad" title="كان يعمل في الفحص السابق">⬇ توقف</span>');
  else if(was!=='ok' && now==='ok') out.push('<span class="chg ok" title="لم يكن يعمل سابقاً">⬆ عاد للعمل</span>');
  if(p.e && r.exp_ts && r.exp_ts > p.e + 3600) out.push('<span class="chg info" title="تغيّر تاريخ الانتهاء">🔄 جُدّد</span>');
  return out.join(' ');
}

let dupInfo = {};
function computeDup(){
  dupInfo = {};
  const groups = {};
  rows.forEach(r => { const g = keyHost(r.host); (groups[g] = groups[g] || []).push(r); });
  for(const g in groups){
    const list = groups[g];
    if(list.length < 2) continue;
    const best = bestOf(list), g0 = grp(best.state);
    // النجمة لحساب يعمل، أو لحساب لم يُفحص بعد وصلاحيته معروفة — لا لمحظور أو منتهٍ
    const known = g0==='ok' || (g0==='pending' && (best.unlimited || (best.days_left ?? -1) >= 0));
    for(const r of list) dupInfo[r.id] = {count:list.length, best: known && r===best};
  }
}
const TYPES = [['xtream','Xtream'],['stalker','Stalker'],['m3u','M3U']];
function cellHtml(c, r, i){
  const [lbl, cls] = ST[r.state] || ST.error;
  switch(c){
    case 'sel': return `<td><input type="checkbox" class="rsel" ${r.sel?'checked':''}></td>`;
    case 'n': return `<td class="drag" title="اسحب لإعادة الترتيب، أو اكتب رقم الترتيب ثم Enter"><span class="dh">⠿</span><input type="text" inputmode="numeric" class="ordin ltr" data-id="${r.id}" value="${i+1}" data-v="${i+1}"></td>`;
    case 'st': return `<td><span class="b ${cls}">${lbl}</span>${changeBadge(r) ? '<br>'+changeBadge(r) : ''}</td>`;
    case 'host': {
      const di = dupInfo[r.id];
      const dupBadge = di ? `<span class="dup" title="سيرفر مكرر بمستخدمين مختلفين (${di.count} مرات)">🔁${di.count}</span>${di.best?'<span class="best" title="الأفضل بين المكرر: يعمل، ثم الأطول صلاحية">⭐</span>':''}` : '';
      const adb = (r.adult && r.adult.adult) ? `<span class="adb" data-act="unadult" title="يحتوي محتوى للكبار:\n${esc(r.adult.hits.slice(0,10).join('\n'))}\n\n(اضغط لإزالة العلامة إن كان التصنيف خاطئاً)">🔞</span>` : '';
      const vpnOn = r.vpnMark===true || (r.viaProxy && r.vpnMark!==false);
      const via = adb + (vpnOn ? `<span class="viap" data-act="unvpn" style="cursor:pointer" title="${r.viaProxy ? 'يعمل عبر VPN فقط' : 'علامة تذكير: يحتاج VPN'}\n(اضغط لإزالة العلامة)">🛡️ VPN</span>` : '') + (r.ua ? `<span class="viap" title="هوية مخصصة: ${esc(r.ua)}">🪪</span>` : '');
      const t = r.type || 'xtream';
      const ts = `<select class="typesel" title="نوع السيرفر — غيّره ثم أعد الفحص">${TYPES.map(([v,l])=>`<option value="${v}" ${v===t?'selected':''}>${l}</option>`).join('')}</select>`;
      return `<td class="ltr hostcell">${ts}${via}${dupBadge}<input type="text" class="datain ltr" data-id="${r.id}" data-f="host" value="${esc(r.host)}" title="عنوان السيرفر — عدّله ثم أعد الفحص 🔁"></td>`;
    }
    case 'user': return `<td><input type="text" class="datain ltr" data-id="${r.id}" data-f="username" value="${esc(r.username)}"></td>`;
    case 'pass': return `<td><input type="text" class="datain ltr" data-id="${r.id}" data-f="password" value="${esc(r.password)}"></td>`;
    case 'exp': return `<td class="ltr">${r.exp_date ? esc(r.exp_date) : (r.unlimited ? '∞' : '—')}</td>`;
    case 'days': return `<td>${daysTxt(r)}</td>`;
    case 'conn': return `<td class="ltr">${(r.max_cons!=null || r.active_cons!=null) ? esc(`${r.active_cons ?? '?'} / ${r.max_cons ?? '?'}`) : '—'}</td>`;
    case 'ping': return `<td class="ltr">${r.ping_ms!=null ? esc(r.ping_ms)+' ms' : '—'}</td>`;
    case 'q': {
      if(r.deepBusy) return '<td class="small">⏳</td>';
      const q = QL[qOf(r)]; if(!q) return '<td>—</td>';
      return `<td><span class="b ${q[1]}" title="${esc((q===QL.confirmed ? 'أكّدت يدوياً أن بثه يعمل\n' : '') + (r.deepMsg||''))}">${q[0]}</span>${r.kbps?`<div class="small ltr">${esc(r.kbps)} kbps</div>`:''}</td>`;
    }
    case 'score': { const s = scoreOf(r); return `<td class="score" style="color:${s==null?'var(--mute)':s>=75?'var(--ok)':s>=50?'var(--warn)':'var(--bad)'}">${s==null?'—':s}</td>`; }
    case 'rel': { const p = relOf(r), x = r.rel || {n:0}; return `<td class="score" style="color:${p==null?'var(--mute)':p>=95?'var(--ok)':p>=80?'var(--warn)':'var(--bad)'}" title="${p==null ? 'تظهر النسبة بعد 3 فحوص متباعدة — لديه '+esc(x.n) : 'وُجد يعمل في '+esc(x.ok)+' من آخر '+esc(x.n)+' فحصاً'}">${p==null?'—':p+'%'}</td>`; }
    case 'chs': {
      const x = r.chs; if(!x) return '<td class="small">—</td>';
      if(x.busy) return '<td class="small">⏳ جاري البحث</td>';
      if(x.error) return `<td class="small" title="${esc(x.error)}" style="color:var(--off)">تعذّر</td>`;
      if(!x.count) return `<td class="small" title="من أصل ${esc(x.total)} قناة">لا يوجد</td>`;
      const v = x.verified, vb = !v ? '' : v.ok ? ' <span title="تم التأكد أن «'+esc(v.name)+'» تبث">✅</span>' : ' <span title="'+esc((v.name||'')+': '+(v.why||'لا تبث'))+'">⚠️</span>';
      const by = x.by || {live:x.count}, KI = {live:'📺', vod:'🎬', series:'📂'};
      const lbl = ['live','vod','series'].filter(k => by[k]).map(k => KI[k] + ' ' + esc(by[k])).join(' ') || ('📺 ' + esc(x.count));
      return `<td><button class="chbtn" data-act="chs" title="${esc((x.matches||[]).slice(0,8).map(m=>m.name).join('، '))}">${lbl}</button>${vb}</td>`;
    }
    case 'note': return `<td><input type="text" class="notein" data-id="${r.id}" value="${esc(r.note||'')}" placeholder="#وسم أو ملاحظة"></td>`;
    case 'msg': return `<td class="small note" title="${esc(r.message||'')}${r.scheme_note?' — '+esc(r.scheme_note):''}">${esc(r.message||'')}</td>`;
    case 'name': return `<td><input type="text" class="namein ltr" data-id="${r.id}" value="${esc(r.title || defaultName(r.host))}" placeholder="${esc(defaultName(r.host))}" title="اسم السيرفر عند التصدير إلى iptvnator"></td>`;
    case 'acts': return `<td class="acts"><div class="ag"><button class="icon ap" data-act="play" title="تشغيل / معاينة">▶</button><button class="icon" data-act="info" title="تفاصيل">🔍</button><button class="icon" data-act="copy" title="نسخ رابط M3U">📋</button><button class="icon ad" data-act="del" title="حذف السيرفر">✕</button><button class="icon" data-act="up" title="للأعلى">▲</button><button class="icon" data-act="down" title="للأسفل">▼</button><button class="icon" data-act="re" title="إعادة الفحص">🔁</button></div></td>`;
  }
  return '<td></td>';
}
const rowClass = r => { const di = dupInfo[r.id]; return `${r.id===curRow?'currow':''} ${r.sel?'selrow':''} ${di&&di.best?'bestrow':''} ${r.viaProxy?'viarow':''} ${r.chs&&r.chs.count>0?'chrow':''}`; };
function rowHtml(r, i){
  const cols = shownCols();
  return `<tr data-id="${r.id}" draggable="true" class="${rowClass(r)}">${cols.map(c => cellHtml(c[0], r, i)).join('')}</tr>`;
}
// يرسم الجزء الظاهر فقط ويزيد عند التمرير، ولا يلمس الصفوف التي لم تتغير
const PAGE = 80; let drawN = PAGE, drawList = [];
function drawRows(list, group){
  const tb = $('#tb'), old = new Map(), want = [];
  for(const tr of tb.children){ if(tr._k) old.set(tr._k, tr); }
  drawList = list;
  const n = Math.min(list.length, drawN), cols = shownCols().length; let last = null;
  const cnt = {}; if(group) list.forEach(r => { const g = keyHost(r.host); cnt[g] = (cnt[g]||0)+1; });
  for(let i=0;i<n;i++){
    const r = list[i];
    if(group){
      const g = keyHost(r.host);
      if(g !== last){ last = g;
        want.push(['g'+g, `<tr class="grph" data-g="${esc(g)}"><td colspan="${cols}"><b class="ltr">🔁 ${esc(g.replace(/^https?:\/\//,''))}</b> <span class="small">(${cnt[g]} حسابات)</span>
          <button class="sec" data-gact="best">⭐ أبقِ الأفضل فقط</button><button class="sec" data-gact="sel">☑ أبقِ المحدد فقط</button><button class="sec" data-gact="check">🔁 افحص المجموعة</button></td></tr>`, null]);
      }
    }
    want.push(['r'+r.id, rowHtml(r, i), r]);
  }
  const fresh = want.filter(([k,h]) => { const t = old.get(k); return !t || t._h !== h; });
  if(fresh.length){
    const box = document.createElement('tbody'); box.innerHTML = fresh.map(x => x[1]).join('');
    const made = [...box.children]; fresh.forEach((x,i) => { made[i]._k = x[0]; made[i]._h = x[1]; x[3] = made[i]; });
  }
  let cur = tb.firstElementChild;
  for(const w of want){
    let tr = w[3];
    if(!tr){
      tr = old.get(w[0]);
      if(w[2]){                                               // صف لم يتغير: أعد ما قد يكون المستخدم بدّله دون حفظ
        const cb = tr.querySelector('.rsel'); if(cb && cb.checked !== !!w[2].sel) cb.checked = !!w[2].sel;
        tr.className = rowClass(w[2]);
        tr.querySelectorAll('input[type=text]').forEach(x => { if(x.value !== x.defaultValue && x !== document.activeElement) x.value = x.defaultValue; });
      }
    } else { const o = old.get(w[0]); if(o){ if(o === cur) cur = cur.nextElementSibling; o.remove(); } }
    if(tr === cur) cur = cur.nextElementSibling; else tb.insertBefore(tr, cur);
  }
  while(cur){ const nx = cur.nextElementSibling; cur.remove(); cur = nx; }
}
function needRow(id){                                         // تأكد أن صف السيرفر مرسوم قبل الانتقال إليه
  const i = drawList.findIndex(r => r.id===id);
  if(i >= drawN){ drawN = i + PAGE; drawRows(drawList, filter==='dups'); }
}
function growTable(){
  const tw = $('.tw'); if(!tw || drawN >= drawList.length || dragId != null) return;
  const inner = tw.scrollHeight > tw.clientHeight + 2;
  if(inner ? tw.scrollTop + tw.clientHeight > tw.scrollHeight - 900 : tw.getBoundingClientRect().bottom < window.innerHeight + 900){ drawN += PAGE; drawRows(drawList, filter==='dups'); }
}
$('.tw').addEventListener('scroll', growTable, {passive:true}); window.addEventListener('scroll', growTable, {passive:true});
function renderHead(){
  const cols = shownCols();
  // كل الأعمدة تُوزَّع على عرض الشاشة بالضبط — بلا تمرير أفقي
  const FLEX = {host:3, user:1.2, pass:1.2, msg:1.8, note:1.1, name:1.4};
  const FMIN = {host:110, user:64, pass:64, msg:80, note:60, name:70};
  const ACTW = 124, hasActs = cols.some(c => c[0]==='acts');          // عمود الأزرار بعرض ثابت لا يُصغَّر
  const W = Math.max(320, ($('.tw').clientWidth || window.innerWidth) - 2) - (hasActs ? ACTW : 0);
  const fixedCols = cols.filter(c => !FLEX[c[0]] && c[0]!=='acts'), flexCols = cols.filter(c => FLEX[c[0]]);
  const fixedSum = fixedCols.reduce((a,c) => a + c[2], 0);
  const flexMin = flexCols.reduce((a,c) => a + FMIN[c[0]], 0), flexW = flexCols.reduce((a,c) => a + FLEX[c[0]], 0) || 1;
  let k = 1;                                                        // معامل تصغير الأعمدة الثابتة عند ضيق الشاشة
  if(fixedSum + flexMin > W) k = Math.max(0.55, (W - flexMin) / fixedSum);
  const extra = Math.max(0, W - fixedSum*k - flexMin);
  const wOf = c => c[0]==='acts' ? 0 : FLEX[c[0]] ? FMIN[c[0]] + extra*FLEX[c[0]]/flexW : c[2]*k;
  const total = cols.reduce((a,c) => a + wOf(c), 0), k2 = total > W ? W/total : 1;
  $('#cg').innerHTML = cols.map(c => `<col style="width:${c[0]==='acts' ? ACTW : Math.floor(wOf(c)*k2)}px">`).join('');
  const tb = $('#cg').closest('table'); tb.style.minWidth = ''; tb.classList.toggle('tight', k < 0.95 || k2 < 1); tb.classList.toggle('xtight', k < 0.75 || k2 < 0.95);
  const cf = UI.colf || {};
  $('#hr').innerHTML = cols.map(c => c[0]==='sel' ? '<th><input type="checkbox" id="selAll" title="تحديد الكل"></th>'
    : FCOL[c[0]] ? `<th title="${c[1]}"><div class="thf"><span>${c[1]}</span><button class="fbtn ${cf[c[0]]?'on':''}" data-fc="${c[0]}" title="فلتر العمود">▾</button></div></th>` : `<th>${c[1]}</th>`).join('');
  $('#clrF').classList.toggle('on', Object.keys(cf).length>0);
}

// ---------------- فلاتر الأعمدة (مثل إكسل) ----------------
const bucketDays = r => r.unlimited ? 'غير محدود ∞' : r.days_left==null ? '— غير معروف' : r.days_left<0 ? 'منتهي' : r.days_left<=7 ? '0–7 أيام' : r.days_left<=30 ? '8–30 يوماً' : r.days_left<=90 ? '31–90 يوماً' : r.days_left<=365 ? '91–365 يوماً' : 'أكثر من سنة';
const FCOL = {
  st: r => (ST[r.state]||ST.error)[0],
  host: r => String(r.host||'').replace(/^https?:\/\//i,'').replace(/\/+$/,'').toLowerCase() || '—',
  user: r => r.username || '—',
  pass: r => r.password || '—',
  exp: r => r.exp_date || (r.unlimited ? '∞' : '—'),
  days: bucketDays,
  conn: r => r.max_cons!=null ? 'حد '+r.max_cons : '—',
  ping: r => r.ping_ms==null ? '—' : r.ping_ms<400 ? 'أقل من 400 ms' : r.ping_ms<1000 ? '400–1000 ms' : r.ping_ms<3000 ? '1–3 ث' : 'أكثر من 3 ث',
  q: r => (QL[qOf(r)]||['—'])[0],
  score: r => { const v = scoreOf(r); return v==null ? '—' : v>=75 ? '75–100' : v>=50 ? '50–74' : 'أقل من 50'; },
  rel: r => { const p = relOf(r); return p==null ? '— لم يكتمل' : p>=95 ? '95–100%' : p>=80 ? '80–94%' : p>=50 ? '50–79%' : 'أقل من 50%'; },
  note: r => (r.note||'').trim() || '— بدون',
  chs: r => !r.chs ? '—' : r.chs.error ? 'تعذّر' : r.chs.count>0 ? (r.chs.verified && r.chs.verified.ok ? 'يحتوي ✅ يبث' : 'يحتوي') : 'لا يحتوي',
  name: r => (r.title || defaultName(r.host)) || '—',
};
const passCol = (r, skip) => { const cf = UI.colf || {}; for(const c in cf){ if(c===skip || !FCOL[c]) continue; if(!cf[c].includes(FCOL[c](r))) return false; } return true; };
let fmCol = null;
function openFMenu(col, btn){
  fmCol = col;
  const base = baseList().filter(r => passCol(r, col));
  const cnt = new Map(); base.forEach(r => { const v = FCOL[col](r); cnt.set(v, (cnt.get(v)||0)+1); });
  const cur = (UI.colf||{})[col];
  (cur||[]).forEach(v => { if(!cnt.has(v)) cnt.set(v, 0); });
  const vals = [...cnt.keys()].sort((a,b) => String(a).localeCompare(String(b), 'ar', {numeric:true}));
  const m = $('#fmenu'); m.classList.toggle('pblur', col==='user' || col==='pass');
  m.innerHTML = `<input type="search" id="fmQ" placeholder="بحث في القيم...">
    <label><input type="checkbox" id="fmAll"> <span><b>تحديد الكل</b></span></label>
    <div class="fl">${vals.map(v => `<label><input type="checkbox" class="fmv" value="${esc(v)}" ${!cur||cur.includes(v)?'checked':''}> <span title="${esc(v)}">${esc(v)}</span><em>${cnt.get(v)}</em></label>`).join('')}</div>
    <div class="frow"><button id="fmOk">تطبيق</button><button class="sec" id="fmClr">مسح الفلتر</button></div>`;
  const syncAll = () => { const b = [...m.querySelectorAll('.fmv')].filter(x => x.closest('label').style.display!=='none'); $('#fmAll').checked = b.length>0 && b.every(x => x.checked); };
  syncAll();
  $('#fmQ').oninput = () => { const q = $('#fmQ').value.trim().toLowerCase(); m.querySelectorAll('.fmv').forEach(x => x.closest('label').style.display = !q || x.value.toLowerCase().includes(q) ? '' : 'none'); syncAll(); };
  $('#fmAll').onchange = () => { m.querySelectorAll('.fmv').forEach(x => { if(x.closest('label').style.display!=='none') x.checked = $('#fmAll').checked; }); };
  m.querySelector('.fl').onchange = syncAll;
  $('#fmOk').onclick = () => {
    const all = [...m.querySelectorAll('.fmv')], on = all.filter(x => x.checked).map(x => x.value);
    UI.colf = UI.colf || {};
    if(on.length===all.length) delete UI.colf[col]; else UI.colf[col] = on; dropHiddenSel();
    closeFMenu(); render();
  };
  $('#fmClr').onclick = () => { if(UI.colf) delete UI.colf[col]; closeFMenu(); render(); };
  m.classList.add('on');
  const rc = btn.getBoundingClientRect(), w = m.offsetWidth, h = m.offsetHeight;
  m.style.left = Math.max(8, Math.min(window.innerWidth - w - 8, rc.right - w)) + 'px';
  m.style.top = Math.max(8, Math.min(window.innerHeight - h - 8, rc.bottom + 4)) + 'px';
  $('#fmQ').focus();
}
function closeFMenu(){ $('#fmenu').classList.remove('on'); fmCol = null; }
$('#fmenu').onclick = e => e.stopPropagation();
$('#fmenu').addEventListener('keydown', e => { if(e.key==='Enter'){ e.preventDefault(); $('#fmOk').click(); } });
document.addEventListener('click', closeFMenu);
window.addEventListener('resize', closeFMenu);
$('#clrF').onclick = () => { UI.colf = {}; render(); toast('تم مسح كل فلاتر الأعمدة'); };

function visible(){
  const list = sortList(baseList().filter(r => passCol(r, null)));
  if(filter !== 'dups') return list;
  // المتشابهة: كل مجموعة متتالية، والأفضل ⭐ أولاً ثم الأطول صلاحية
  const order = [], groups = {};
  list.forEach(r => { const g = keyHost(r.host); if(!groups[g]){ groups[g] = []; order.push(g); } groups[g].push(r); });
  const dv = r => r.unlimited ? 1e9 : (r.days_left ?? -1e9);
  return order.flatMap(g => groups[g].sort((a,b) => ((dupInfo[b.id]&&dupInfo[b.id].best?1:0) - (dupInfo[a.id]&&dupInfo[a.id].best?1:0)) || (dv(b)-dv(a))));
}
function baseList(){
  const q = $('#q').value.trim().toLowerCase();
  const fm = r => {
    if(filter==='all') return true;
    if(filter==='viaproxy') return vpnShown(r);
    if(filter==='chmatch') return !!(r.chs && r.chs.count>0);
    if(filter==='adult') return !!(r.adult && r.adult.adult);
    if(filter==='dups') return !!dupInfo[r.id];
    if(filter==='soon7' || filter==='soon30'){ const n = filter==='soon7' ? 7 : 30; return grp(r.state)==='ok' && !r.unlimited && r.days_left!=null && r.days_left>=0 && r.days_left<=n; }
    return grp(r.state)===filter;
  };
  return rows.filter(r => fm(r) && (!q || (r.host+' '+r.username+' '+(r.note||'')+' '+(r.title||'')).toLowerCase().includes(q)));
}
function sortList(list){
  const s = $('#sort').value;
  const dv = r => r.unlimited ? 1e9 : (r.days_left ?? -1e9);
  if(s==='daysDesc') list.sort((a,b)=>dv(b)-dv(a));
  else if(s==='daysAsc') list.sort((a,b)=>{const x=a.days_left??1e9, y=b.days_left??1e9; return (a.unlimited?1e9:x)-(b.unlimited?1e9:y);});
  else if(s==='state') list.sort((a,b)=>(ORDER[a.state]??9)-(ORDER[b.state]??9));
  else if(s==='ping') list.sort((a,b)=>(a.ping_ms??1e9)-(b.ping_ms??1e9));
  else if(s==='score') list.sort((a,b)=>(scoreOf(b)??-1)-(scoreOf(a)??-1));
  else if(s==='rel') list.sort((a,b)=>((relOf(b)??-1)-(relOf(a)??-1)) || (((b.rel||{}).n||0)-((a.rel||{}).n||0)));
  else if(s==='chs') list.sort((a,b)=>((b.chs&&b.chs.count)||0)-((a.chs&&a.chs.count)||0));
  return list;
}
// المحدد = المحدد الظاهر فقط. البحث وتغيّر الحالة يخفيان التحديد مؤقتاً، وتغيير الفلتر يلغيه عمّا لا ينطبق عليه
const selected = () => { if(!rows.some(r => r.sel)) return []; const vs = new Set(visible()); return rows.filter(r => r.sel && vs.has(r)); };
function dropHiddenSel(){ const vs = new Set(visible()); rows.forEach(r => { if(r.sel && !vs.has(r)) r.sel = false; }); }
function renderStats(){
  const c = {all:rows.length, ok:0, expired:0, bad:0, offline:0, pending:0, viaproxy:0, soon7:0, soon30:0, chmatch:0, adult:0, dups:0};
  rows.forEach(r => { c[grp(r.state)]++; if(vpnShown(r)) c.viaproxy++; if(r.chs && r.chs.count>0) c.chmatch++; if(r.adult && r.adult.adult) c.adult++; if(dupInfo[r.id]) c.dups++;
    if(grp(r.state)==='ok' && !r.unlimited && r.days_left!=null && r.days_left>=0){ if(r.days_left<=7) c.soon7++; if(r.days_left<=30) c.soon30++; } });
  const col = {ok:'var(--ok)',expired:'var(--warn)',bad:'var(--bad)',offline:'var(--off)',pending:'var(--mute)',all:'var(--text)',viaproxy:'#6ee7b7',soon7:'var(--warn)',soon30:'var(--warn)',chmatch:'#fbbf24',adult:'#f87171',dups:'#c4b5fd'};
  const anyAdult = rows.some(r => r.adult && r.adult.adult);
  $('#stats').innerHTML = FILTERS.filter(([k]) => (k!=='chmatch' || hasCh()) && (k!=='adult' || anyAdult) && (k!=='dups' || c.dups>0)).map(([k,l]) => `<div class="stat ${filter===k?'sel':''}" data-f="${k}" title="${l}"><b style="color:${col[k]}">${c[k]}</b><span class="small">${l}</span></div>`).join('');
  const n = selected().length;
  $('#bulk').classList.toggle('on', n>0); $('#bulkN').textContent = n;
}
let renderKey = '', dragId = null;
let curRow = null;   // السيرفر الذي يجري تحريكه — يبقى مميزاً ويتبعه العرض
function render(){
  computeDup();
  renderHead();
  const list = visible();
  if(renderKey !== filter+'|'+$('#sort').value+'|'+$('#q').value){ renderKey = filter+'|'+$('#sort').value+'|'+$('#q').value; drawN = PAGE; }
  drawRows(list, filter === 'dups');
  const sa = $('#selAll'); if(sa){ sa.checked = list.length>0 && list.every(r=>r.sel); }
  $('#empty').style.display = rows.length ? (list.length ? 'none' : 'block') : 'block';
  if(rows.length && !list.length) $('#empty').textContent = 'لا توجد نتائج مطابقة للتصفية الحالية.';
  renderStats();
  saveSoon();
}
// تحديث تدريجي: يعيد رسم الصفوف المتغيرة فقط أثناء الفحص
const dirty = new Set(); let lastFull = 0, flushT = 0;
function touch(r){ dirty.add(r.id); scheduleRender(); }
function scheduleRender(){ if(renderQueued) return; renderQueued = true; requestAnimationFrame(flush); }
function flush(){
  renderQueued = false;
  const plain = $('#sort').value==='orig' && filter==='all' && !$('#q').value.trim() && !Object.keys(UI.colf||{}).length;
  const ae = document.activeElement, editing = !!(ae && ae.closest && ae.closest('#tb'));
  if(dirty.size && plain){
    computeDup();
    const idx = {}; visible().forEach((r,i) => idx[r.id]=i);
    let left = false;
    [...dirty].forEach(id => {
      const r = rows.find(x => x.id===id), tr = $('#tb').querySelector(`tr[data-id="${id}"]`);
      if(tr && tr.contains(ae)){ left = true; return; }
      dirty.delete(id);
      if(r && tr && idx[id]!=null){ const h = rowHtml(r, idx[id]); if(tr._h !== h){ const t = document.createElement('tbody'); t.innerHTML = h; const nt = t.firstElementChild; nt._k = 'r'+id; nt._h = h; tr.replaceWith(nt); } }
    });
    renderStats(); saveSoon();
    if(left) setTimeout(scheduleRender, 800);
    return;
  }
  dirty.clear();
  if(editing && running){ setTimeout(scheduleRender, 800); return; }
  const now = Date.now();
  if(now - lastFull < 350){ clearTimeout(flushT); flushT = setTimeout(()=>{ lastFull = Date.now(); render(); }, 350); return; }
  lastFull = now; render();
}

function setBtns(){
  $('#btnStop').disabled = !running; document.body.classList.toggle('chk', running);
  ['#btnGo','#btnExtract','#btnCheckAll','#btnRecheck','#btnClear','#btnClearText','#bkCheck','#btnChSearch'].forEach(s => { const e=$(s); if(e) e.disabled = running; });
}

function checkPayload(r, extra){
  let p;
  if(r.type==='stalker') p = {type:'stalker', portal:r.portal||r.host, mac:r.mac||r.username};
  else if(r.type==='m3u') p = {type:'m3u', url:r.m3uurl||r.host};
  else p = {host:hostOf(r), username:r.username, password:r.password};
  if(proxyOf(r)) p.proxy = proxyOf(r);
  if(r.ua) p.ua = r.ua;
  return Object.assign(p, extra||{});
}
function newRow(a){
  const r = Object.assign({state:'pending'}, a, {id:++seq});
  if(!r.type) r.type = 'xtream';
  return r;
}
// إن كانت فلاتر الأعمدة تخفي سيرفرات أُضيفت للتو فأزلها حتى لا تختفي الإضافة
function unhideNew(list){
  if(!Object.keys(UI.colf||{}).length || !list.length) return;
  if(list.some(r => !passCol(r, null))){ UI.colf = {}; toast('تم مسح فلاتر الأعمدة لإظهار السيرفرات المضافة'); }
}
async function doExtract(){
  const text = $('#inp').value;
  if(!text.trim()){ msg('الصق السيرفرات أولاً.'); return []; }
  let res;
  try { res = await api('/api/extract', {text}); }
  catch(e){ msg('تعذر الاتصال بالأداة — تأكد أن نافذة البرنامج ما زالت مفتوحة.'); return []; }
  const byKey = {}; rows.forEach(r => byKey[key(r)] = r);
  let added = 0; const current = [];
  for(const a of res.accounts){
    const kk = key(a);
    let r = byKey[kk];
    if(!r){ r = newRow(a); rows.push(r); byKey[kk] = r; added++; }
    else if(!hasPort(r.host) && hasPort(a.host)){ r.host = a.host; r.m3u = ''; }
    current.push(r);
  }
  unhideNew(current);
  msg(res.accounts.length ? `تم استخراج ${res.accounts.length} حساب (${added} جديد).` : 'لم يتم العثور على بيانات سيرفرات في النص.');
  render();
  return current;
}

function restoreStopped(list){            // ما كان قيد الفحص لحظة الإيقاف يعود لحالته السابقة
  list.forEach(r => { if(r.state==='checking'){ const p = r._prev || {}; r.state = p.state && p.state!=='checking' ? p.state : 'pending'; r.message = p.message || 'أُوقف الفحص'; } r.deepBusy = false; delete r._prev; });
}
// يجرّب الاتصال المباشر أولاً، ثم البروكسي الذي نجح سابقاً. إن توقف البروكسي نعلّم السيرفر ليُجرَّب ببروكسي جديد
async function apiCheck(r, timeout, count){
  const P = (px, trial) => Object.assign(checkPayload(r, {timeout, count}), (r.type||'xtream')==='xtream' ? {host:r.host} : {}, {proxy:px, trial});
  const saved = proxyOf(r); delete r.viaLost;
  const out = await api('/api/check', P('', !!saved));
  if(!saved || grp(out.state)==='expired') return out;
  const add = (o, t) => { o.message = (o.message ? o.message+' — ' : '') + t; return o; };
  if(grp(out.state)==='ok') return Object.assign(add(out, 'عاد يعمل بدون VPN'), {viaProxy:false, proxyUsed:''});
  const o2 = await api('/api/check', P(saved, false));
  if(grp(o2.state)==='ok') return add(o2, 'يعمل عبر VPN');
  if(grp(o2.state)!=='offline') return o2;
  r.viaLost = true;
  return add(Object.assign({}, out, {prev:o2.prev, hist:o2.hist}), 'توقف البروكسي المحفوظ');
}
async function checkOne(r, timeout, count, deep){
  r._prev = {state:r.state, message:r.message};
  r.state = 'checking'; r.message = ''; touch(r);
  const keepQ = {quality:r.quality, kbps:r.kbps, deepMsg:r.deepMsg};
  try {
    Object.assign(r, await apiCheck(r, timeout, count));
    Object.assign(r, keepQ);
  } catch(e){ if(stop){ restoreStopped([r]); touch(r); return; } r.state = 'error'; r.message = 'تعذر الاتصال بالأداة: ' + e.message; }
  delete r._prev;
  if(stop){ touch(r); return; }
  if(grp(r.state)!=='ok' && r.http_code && !r.ua && SET.ua_auto!==false){   // رفض السيرفر — جرّب هويات أخرى
    r.message = (r.message||'') + ' — جاري تجربة هويات مشغّل أخرى...'; touch(r);
    try{
      const d = await api('/api/ua_detect', checkPayload(r, {stream:false, timeout: Math.min(10, timeout||10)}));
      if(d.best && !d.default_ok){
        r.ua = d.best;
        Object.assign(r, await apiCheck(r, timeout, count), keepQ);
        if(grp(r.state)==='ok') r.message = 'يعمل بهوية ' + d.best_name + ' (اكتُشفت تلقائياً)'; else delete r.ua;
      }
    }catch(e){}
    r.message = String(r.message||'').replace(' — جاري تجربة هويات مشغّل أخرى...', '');
  }
  if(!stop && deep && grp(r.state)==='ok' && (r.type||'xtream')==='xtream') await deepOne(r, timeout);
  if(!stop && grp(r.state)==='ok' && SET.adult_scan!==false) await adultOne(r, timeout);
  touch(r);
}
async function adultOne(r, timeout){
  try{
    const a = await api('/api/adult', checkPayload(r, {timeout: Math.max(15, timeout||15)}));
    if(r.adult && r.adult.manual) return;               // المستخدم أزال العلامة يدوياً — لا تُعِدها
    if(!a.error) r.adult = {adult: !!a.adult, hits: a.hits||[]};
  }catch(e){}
}
async function deepOne(r, timeout){
  if(watching(r)){ r.deepMsg = 'أُجّل الفحص العميق — تشاهد هذا السيرفر الآن'; return; }
  r.deepBusy = true; touch(r);
  try{
    const d = await api('/api/deep', {host:hostOf(r), username:r.username, password:r.password, timeout:timeout||15, proxy:proxyOf(r), ua:r.ua||''});
    if(d.error) throw new Error(d.error);
    r.quality = d.quality; r.kbps = d.kbps; r.ttfb = d.ttfb_ms; r.deepMsg = d.message || ''; r.deepRes = d;
  }catch(e){ if(!stop) r.deepMsg = 'تعذر الفحص العميق'; }
  r.deepBusy = false;
}

async function runChecks(list, opt){
  if(running || !list.length) return;
  opt = opt || {}; const before = new Map(list.map(r => [r.id, grp(r.state)]));
  running = true; stop = false; setBtns();
  const conc = Math.max(1, Math.min(50, +$('#conc').value || 8));
  const timeout = Math.max(3, Math.min(120, +$('#tmo').value || 15));
  const count = $('#countch').checked, deep = $('#deep').checked;
  let i = 0, done = 0; const total = list.length;
  $('#bar').style.width = '0%';
  msg(`جاري فحص ${total} حساب...`);
  async function worker(){
    while(!stop && i < list.length){
      const r = list[i++];
      await checkOne(r, timeout, count, deep);
      if(stop) break;
      done++;
      $('#bar').style.width = (done/total*100).toFixed(1) + '%';
      msg(`تم فحص ${done} من ${total}`);
    }
  }
  await Promise.all(Array.from({length:Math.min(conc, total)}, worker));
  if(stop) restoreStopped(list);
  const ok = list.filter(r => grp(r.state)==='ok').length;
  msg(stop ? `تم الإيقاف بعد فحص ${done} من ${total}.` : `انتهى الفحص: ${ok} يعمل من أصل ${total}.`);
  render();
  // الخيار المفعّل يعيد كل غير العاملة، وبدونه نعيد فقط ما كان يعمل عبر VPN وتوقف بروكسيه
  const again = !stop && $('#retryproxy') && $('#retryproxy').checked;
  const redo = stop ? [] : list.filter(r => ['offline','bad'].includes(grp(r.state)) && (again || r.viaLost));
  list.forEach(r => { delete r.viaLost; });
  if(redo.length) await retryViaProxy(redo);
  running = false; setBtns();
  render();
  if(!stop && !opt.quiet) afterCheck(list, before, !!opt.auto).catch(()=>{});
}

async function retryViaProxy(failed){
  if(!failed.length) return;
  const manual = ($('#proxy').value || '').trim();
  let proxies = [];
  if(manual) proxies.push(manual);
  msg(`جاري تجهيز بروكسيات VPN لإعادة تجربة ${failed.length} سيرفراً...`);
  try{
    const pr = await api('/api/find_proxies', {country:'us', count:6});
    if(pr.ok) proxies = proxies.concat(pr.proxies);
  }catch(e){}
  if(!proxies.length){
    msg('لم أجد VPN أمريكي يعمل الآن. أدخل بروكسي/VPN جيداً في خانة البروكسي بالأعلى ثم أعد المحاولة.');
    return;
  }
  const timeout = Math.max(12, Math.min(120, (+$('#tmo').value || 15) + 10));
  const conc = Math.max(1, Math.min(12, +$('#conc').value || 6));
  const deep = $('#deep').checked;
  let i = 0, done = 0, fixed = 0; const total = failed.length;
  $('#bar').style.width = '0%';
  async function w(){
    while(!stop && i < failed.length){
      const r = failed[i++];
      r._prev = {state:r.state, message:r.message};
      let best = null, usedPx = '';
      for(const px of proxies){
        if(stop) break;
        r.state = 'checking'; r.message = 'تجربة عبر VPN...'; touch(r);
        let res;
        try{ res = await api('/api/check', Object.assign(checkPayload(r, {timeout}), (r.type||'xtream')==='xtream' ? {host:r.host} : {}, {proxy:px})); }
        catch(e){ continue; }
        if(grp(res.state)==='ok'){ best = res; usedPx = px; break; }
        if(!best || (grp(res.state)!=='offline' && grp(best.state)==='offline')){ best = res; usedPx = px; }
      }
      if(best){
        Object.assign(r, best);
        if(grp(r.state)==='ok'){ r.viaProxy = true; r.proxyUsed = usedPx; fixed++; r.message = (r.message?r.message+' — ':'') + 'يعمل عبر VPN';
          if(deep && (r.type||'xtream')==='xtream') await deepOne(r, timeout); }
        else if(!r.viaProxy) r.proxyUsed = '';                   // من كان يعمل عبر VPN تبقى علامته
      }
      done++;
      $('#bar').style.width = (done/total*100).toFixed(1) + '%';
      msg(`إعادة المحاولة عبر VPN: ${done}/${total} (نجح ${fixed})`);
      touch(r);
    }
  }
  await Promise.all(Array.from({length:Math.min(conc, total)}, w));
  if(stop){ restoreStopped(failed); msg(`تم إيقاف إعادة المحاولة عبر VPN — نجح ${fixed} من ${done}.`); return; }
  msg(`انتهت إعادة المحاولة عبر VPN: ${fixed} سيرفراً يعمل من أصل ${total} — جُرّب ${proxies.length} بروكسي.`);
}

async function copyText(t){
  try { await navigator.clipboard.writeText(t); }
  catch(e){ const ta=document.createElement('textarea'); ta.value=t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
}
const NATIVE = () => window.pywebview && window.pywebview.api;
function downloadBlob(blob, name){
  if(NATIVE()){                                   // نافذة مستقلة: نافذة حفظ أصلية
    const fr = new FileReader();
    fr.onload = async () => {
      try{
        const r = await window.pywebview.api.save_file(name, String(fr.result).split(',')[1] || '');
        if(r && r.ok) toast('تم الحفظ: ' + r.path); else if(r && !r.cancel) toast('تعذّر الحفظ');
      }catch(e){ toast('تعذّر الحفظ'); }
    };
    fr.readAsDataURL(blob); return;
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  a.click(); setTimeout(()=>URL.revokeObjectURL(a.href), 2000);
}
function stamp(){ return new Date().toISOString().slice(0,16).replace(/[:T]/g,'-'); }
function exportCsvFallback(list){
  const head = ['الحالة','السيرفر','المستخدم','كلمة المرور','تاريخ الانتهاء','الأيام المتبقية','الاتصالات النشطة','الحد الأقصى','تاريخ الإنشاء','الاستجابة ms','التقييم','الجودة','ملاحظات','رابط M3U'];
  const q = v => '"' + String(v ?? '').replace(/"/g,'""') + '"';
  const lines = [head.map(q).join(',')];
  for(const r of list){
    lines.push([ (ST[r.state]||ST.error)[0], r.host, r.username, r.password,
      r.exp_date || (r.unlimited?'غير محدود':''), r.unlimited?'غير محدود':(r.days_left ?? ''),
      r.active_cons, r.max_cons, r.created, r.ping_ms, scoreOf(r) ?? '', (QL[qOf(r)]||[''])[0], r.message, r.m3u ].map(q).join(','));
  }
  downloadBlob(new Blob(['﻿' + lines.join('\r\n')], {type:'text/csv;charset=utf-8'}), 'iptv_results_' + stamp() + '.csv');
}
async function exportXlsx(list){
  list = list || visible();
  if(!list.length) return toast('لا توجد نتائج للتصدير');
  toast('جاري تجهيز ملف إكسل...');
  try{
    const res = await fetch('/api/export', {method:'POST', headers:{'Content-Type':'application/json','X-IPTV-Checker':'1'}, body:JSON.stringify({rows:list})});
    if(!res.ok) throw new Error('HTTP '+res.status);
    downloadBlob(await res.blob(), 'iptv_results_' + stamp() + '.xlsx');
    toast('تم تصدير ملف إكسل');
  }catch(e){ toast('تعذّر إنشاء إكسل — تم التصدير بصيغة CSV بدلاً منه'); exportCsvFallback(list); }
}
const m3uOf = r => (r.type==='m3u') ? (r.m3uurl||r.host) : (r.type==='stalker') ? (r.portal||r.host) : (r.m3u || `${hostOf(r)}/get.php?username=${encodeURIComponent(r.username)}&password=${encodeURIComponent(r.password)}&type=m3u_plus&output=ts`);
function m3uFile(list){
  const ok = list.filter(r => grp(r.state)==='ok');
  if(!ok.length) return toast('لا توجد سيرفرات شغالة');
  const body = '#EXTM3U\n' + ok.map(r => `#EXTINF:-1 tvg-name="${(r.title||defaultName(r.host)).replace(/"/g,"'")}",${r.title||defaultName(r.host)}\n${m3uOf(r)}`).join('\n') + '\n';
  downloadBlob(new Blob([body], {type:'audio/x-mpegurl'}), 'iptv_working_' + stamp() + '.m3u');
  toast(`تم حفظ ملف M3U (${ok.length} سيرفر)`);
}
async function copyLinks(list, onlyOk){
  const l = onlyOk ? list.filter(r => grp(r.state)==='ok') : list;
  if(!l.length) return toast('لا توجد سيرفرات لنسخها');
  await copyText(l.map(m3uOf).join('\n')); toast(`تم نسخ ${l.length} رابط`);
}
// حذف مع تراجع
function delRows(ids){
  const set = new Set(ids), snap = rows.map((r,i)=>[r,i]).filter(([r]) => set.has(r.id));
  if(!snap.length) return;
  rows = rows.filter(r => !set.has(r.id)); render();
  toast(`تم حذف ${snap.length} سيرفر`, '↩ تراجع', () => {
    snap.forEach(([r,i]) => rows.splice(Math.min(i, rows.length), 0, r)); render(); toast('تم التراجع عن الحذف');
  });
}

$('#btnGo').onclick = async () => {
  const current = await doExtract();
  if(current.length) runChecks(current);
  else msg('لا توجد سيرفرات في النص لفحصها.');
};
$('#btnCheckAll').onclick = () => { if(!rows.length) return toast('لا توجد سيرفرات في القائمة'); runChecks(rows.slice()); };
$('#btnExtract').onclick = doExtract;
$('#btnStop').onclick = () => { if(!running) return; stop = true; msg('جاري الإيقاف...'); try{ runCtl.abort(); }catch(e){} runCtl = new AbortController(); $('#btnStop').disabled = true; };
$('#btnClearText').onclick = () => { $('#inp').value=''; $('#inp').focus(); msg('تم مسح النص فقط — النتائج في الجدول باقية.'); };
$('#btnClear').onclick = () => {
  if(!rows.length){ $('#inp').value=''; return; }
  if(!confirm(`سيتم مسح كل السيرفرات (${rows.length}) والنص. هل تتابع؟`)) return;
  const old = rows, oldTxt = $('#inp').value;
  rows=[]; $('#inp').value=''; $('#bar').style.width='0%'; msg(''); render();
  toast('تم مسح كل النتائج', '↩ تراجع', () => { rows = old; $('#inp').value = oldTxt; render(); });
};
$('#btnRecheck').onclick = () => runChecks(rows.filter(r => grp(r.state)!=='ok'));
$('#btnCopy').onclick = () => copyLinks(visible(), true);
$('#btnM3uFile').onclick = () => m3uFile(visible());
$('#btnCsv').onclick = () => rows.length ? exportXlsx() : toast('لا توجد نتائج للتصدير');
// إجراءات جماعية
$('#bkCheck').onclick = () => runChecks(selected());
$('#bkXlsx').onclick = () => exportXlsx(selected());
$('#bkIptv').onclick = () => exportIptvnator(selected());
$('#bkM3u').onclick = () => m3uFile(selected());
$('#bkLinks').onclick = () => copyLinks(selected(), false);
$('#bkDel').onclick = () => delRows(selected().map(r => r.id));
$('#bkClear').onclick = () => { rows.forEach(r => r.sel=false); render(); };

// ---------------- حفظ/استيراد المشروع ----------------
const PROJ_FIELDS = ['host','username','password','type','portal','mac','isFull','m3uurl','rawM3u','m3uKind','title','userState','portalType','exportedId','autoRefresh','state','status','exp_ts','exp_date','days_left',
  'unlimited','active_cons','max_cons','trial','created','channels','ping_ms','server_tz','message','m3u','viaProxy','proxyUsed','note','quality','kbps','deepMsg','ua','adult','hiddenCats','vpnMark','qOk','rel'];
// كل قيمة قادمة من ملف تُحوَّل إلى نوعها الصحيح قبل عرضها — ملف من شخص آخر لا يستطيع إدخال كود
const NUM_F = ['exp_ts','days_left','active_cons','max_cons','channels','ping_ms','kbps','ttfb'], BOOL_F = ['unlimited','viaProxy','isFull','autoRefresh','qOk'];
const toNum = v => { const n = (typeof v==='string' && v.trim()!=='') ? Number(v) : v; return (typeof n==='number' && isFinite(n)) ? n : null; };
const isObj = v => !!v && typeof v==='object' && !Array.isArray(v);
const strList = v => Array.isArray(v) ? v.filter(x => typeof x==='string' || typeof x==='number').map(String) : [];
function cleanRow(a, strict){
  const o = {};
  for(const k of (strict ? PROJ_FIELDS : Object.keys(a||{}))){
    const v = a[k]; if(v===undefined) continue;
    if(NUM_F.includes(k)) o[k] = toNum(v);
    else if(BOOL_F.includes(k)) o[k] = v===true;
    else if(k==='trial' || k==='vpnMark'){ if(v===true || v===false) o[k] = v; }
    else if(k==='state') o[k] = (Object.hasOwn(ST, v) && v!=='checking') ? v : 'pending';
    else if(k==='quality') o[k] = Object.hasOwn(QL, v) ? v : '';
    else if(k==='type' || k==='portalType') o[k] = ['xtream','stalker','m3u'].includes(v) ? v : 'xtream';
    else if(k==='adult'){ if(isObj(v)){ o[k] = {adult:v.adult===true, hits:strList(v.hits)}; if(v.manual===true) o[k].manual = true; } }
    else if(k==='rel'){ if(isObj(v) && toNum(v.n)!=null && toNum(v.ok)!=null) o[k] = {n:toNum(v.n), ok:toNum(v.ok), since:toNum(v.since)}; }
    else if(k==='hiddenCats'){ if(isObj(v)) o[k] = {live:strList(v.live), vod:strList(v.vod), series:strList(v.series)}; }
    else if(k==='userState'){ if(isObj(v)){ const u = Object.assign({}, v); ['hiddenCategories','hiddenGroupTitles','favorites','recentlyViewed'].forEach(x => { if(x in u && !Array.isArray(u[x])) delete u[x]; }); o[k] = u; } else o[k] = null; }
    else if(PROJ_FIELDS.includes(k)) o[k] = v===null ? null : (typeof v==='string' ? v : (typeof v==='number' || typeof v==='boolean') ? String(v) : '');
    else o[k] = v;                                              // حقول داخلية (جلسة هذا الجهاز فقط)
  }
  return o;
}
// الأيام المتبقية تُحسب من تاريخ الانتهاء في كل مرة، لا من آخر فحص
function refreshExpiry(list){
  const now = Date.now()/1000; let n = 0;
  list.forEach(r => {
    if(r.unlimited || r.state==='checking') return;
    if(!r.exp_ts && /^\d{4}-\d\d-\d\d/.test(r.exp_date||'')){ const t = Date.parse(String(r.exp_date).trim().replace(' ', 'T')); if(!isNaN(t)) r.exp_ts = Math.floor(t/1000); }
    if(!(r.exp_ts > 0)) return;
    const d = Math.floor((r.exp_ts - now)/86400);
    if(r.days_left !== d){ r.days_left = d; n++; }
    if(r.exp_ts < now && grp(r.state)==='ok'){ r.state = 'expired'; r.message = 'انتهى الاشتراك حسب تاريخه — أعد الفحص إن جُدّد'; n++; }
  });
  return n;
}
setInterval(() => {                                             // البرنامج مفتوح لأيام: حدّث كل 10 دقائق
  const ae = document.activeElement; if(running || (ae && ae.closest && ae.closest('#tb,#fmenu')) || $('#fmenu').classList.contains('on')) return;
  if(refreshExpiry(rows)) render();
}, 600000);
function exportProject(){
  if(!rows.length) return toast('لا توجد سيرفرات لحفظها');
  const payload = {app:'IPTV_Checker', format:1, exported_at:new Date().toISOString(), count:rows.length,
    servers: rows.map(r => { const o={}; PROJ_FIELDS.forEach(k => o[k]=r[k]); return o; })};
  downloadBlob(new Blob([JSON.stringify(payload, null, 2)], {type:'application/json'}), 'iptv_project_' + stamp() + '.json');
  toast('تم حفظ المشروع (' + rows.length + ' سيرفر)');
}
function importProject(data){
  let arr = Array.isArray(data) ? data : (data && (data.servers || data.rows));
  if(!arr && data && Array.isArray(data.playlists)){        // نسخة iptvnator الاحتياطية
    const pls = data.playlists.slice().sort((a,b) => {       // iptvnator يحفظ الترتيب في position
      const pa = (a&&a.position!=null)?a.position:1e9, pb = (b&&b.position!=null)?b.position:1e9;
      return pa - pb;
    });
    arr = pls.map(pl => {
      const t = (pl&&pl.portalType) || 'xtream';
      const base = {type:t, portalType:t, title:(pl&&pl.title)||'', userState:(pl&&pl.userState)||null,
                    exportedId:(pl&&pl.exportedId)||null, autoRefresh:(pl&&pl.autoRefresh)||false};
      if(t==='stalker'){ const c=(pl&&pl.connection)||{}; return {...base, host:(c.portalUrl||'').trim(), portal:(c.portalUrl||'').trim(), mac:(c.macAddress||'').trim(), username:(c.macAddress||'').trim(), password:'', isFull:!!c.isFullStalkerPortal}; }
      if(t==='m3u'){ const s=(pl&&pl.source)||{}; return {...base, host:(s.url||'').trim(), m3uurl:(s.url||'').trim(), rawM3u:s.rawM3u||'', m3uKind:s.kind||'url', username:'', password:''}; }
      const c=(pl&&pl.connection)||{}; return {...base, host:(c.serverUrl||c.url||'').trim(), username:(c.username||'').trim(), password:(c.password||'').trim()};
    }).filter(x => x.type==='stalker' ? (x.portal&&x.mac) : x.type==='m3u' ? !!x.m3uurl : (x.host&&x.username&&x.password));
  }
  if(!Array.isArray(arr) || !arr.length){ toast('لا توجد سيرفرات في الملف'); return 0; }
  const valid = a => a && (a.type==='stalker' ? (a.portal&&a.mac) : a.type==='m3u' ? !!a.m3uurl : (a.host&&a.username&&a.password));
  const byKey = {}; rows.forEach(r => { if(hostOf(r)!==r.host) byKey[key(Object.assign({}, r, {host:hostOf(r)}))] = r; }); rows.forEach(r => byKey[key(r)] = r); let added=0;
  for(const raw of arr){
    if(!isObj(raw)) continue;
    const a = cleanRow(raw, true);
    if(!valid(a)) continue;
    const k = key(a);
    const ex = byKey[k];
    if(ex){ if((ex.type||'xtream')==='xtream' && !hasPort(ex.host) && hasPort(a.host)){ ex.host=a.host; ex.m3u=''; } continue; }
    const r = Object.assign({state:'pending'}, a, {id:++seq});
    if(!r.type) r.type='xtream';
    if(!r.m3u && r.type==='xtream') r.m3u = `${a.host}/get.php?username=${encodeURIComponent(a.username)}&password=${encodeURIComponent(a.password)}&type=m3u_plus&output=ts`;
    rows.push(r); byKey[k]=r; added++;
  }
  refreshExpiry(rows);
  if(added){ $('#sort').value = 'orig'; filter = 'all'; $('#q').value=''; }   // اعرض بترتيب الاستيراد نفسه
  render();
  msg(added ? `تم استيراد ${added} سيرفر بنفس ترتيب المصدر. (الترتيب على «يدوي» — أي اختيار ترتيب آخر سيعيد الترتيب).` : 'كل السيرفرات في الملف موجودة مسبقاً.');
  toast('تم استيراد ' + added + ' سيرفر');
  return added;
}
function uuid(){
  try{ return crypto.randomUUID(); }catch(e){
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => { const r=Math.random()*16|0, v=c==='x'?r:(r&0x3|0x8); return v.toString(16); });
  }
}
function exportIptvnator(sel){
  const list = sel || visible();
  if(!list.length) return toast('لا توجد سيرفرات للتصدير');
  // iptvnator يطلب userState كاملاً لكل سيرفر؛ نملأ الحقول الناقصة مع الحفاظ على الموجود
  const fullUserState = (r) => {
    const us = (r.userState && typeof r.userState==='object') ? r.userState : {};
    const t = r.type || r.portalType || 'xtream';
    const base = (t==='m3u')
      ? {favorites:[], recentlyViewed:[], hiddenGroupTitles:[]}
      : {hiddenCategories:[], favorites:[], recentlyViewed:[], playbackPositions:[], sourcePins:[]};
    const out = Object.assign(base, us);   // قيم المستخدم تبقى، والناقص يُملأ بمصفوفات فارغة
    if(r.hiddenCats){                       // المجموعات المخفية في برنامجنا ← صيغة iptvnator
      if(t==='m3u') out.hiddenGroupTitles = (r.hiddenCats.live||[]).slice();
      else {
        const keep = (us.hiddenCategories||[]).filter(x => x && x.xtreamId == null);   // مدخلات قديمة بلا رقم — تبقى كما هي
        const add = [];
        [['live','live'],['vod','movies'],['series','series']].forEach(([k,ct]) => (r.hiddenCats[k]||[]).forEach(id => add.push({categoryType:ct, xtreamId: /^\d+$/.test(id) ? Number(id) : id})));
        out.hiddenCategories = keep.concat(add);
      }
    }
    return out;
  };
  const playlists = list.map((r,i) => {
    const t = r.type || r.portalType || 'xtream';
    const common = {
      portalType:t, exportedId:r.exportedId || uuid(),   // يحافظ على معرّف السيرفر الأصلي ليبقى ربط المفضلات سليماً
      title:((r.title&&r.title.trim()) ? r.title.trim() : (defaultName(r.host) || ('سيرفر '+(i+1)))),
      autoRefresh:r.autoRefresh!=null?r.autoRefresh:false, position:i,
      userState:fullUserState(r)
    };
    if(t==='stalker') return {...common, connection:{portalUrl:r.portal||r.host, macAddress:r.mac||r.username, isFullStalkerPortal:!!r.isFull}};
    if(t==='m3u') return {...common, source:{kind:r.m3uKind||'url', url:r.m3uurl||r.host, rawM3u:(r.rawM3u && r.rawM3u.length) ? r.rawM3u : '#EXTM3U\n'}};   // rawM3u صالح دائماً
    return {...common, connection:{serverUrl:hostOf(r), username:r.username, password:r.password}};
  });
  const payload = {kind:'iptvnator-playlist-backup', version:1, exportedAt:new Date().toISOString(), includeSecrets:true, playlists};
  downloadBlob(new Blob([JSON.stringify(payload, null, 1)], {type:'application/json'}), 'iptvnator-playlist-backup-' + stamp() + '.json');
  toast('تم التصدير إلى iptvnator (' + list.length + ' سيرفر)');
}
$('#btnSave').onclick = exportProject;
$('#btnImport').onclick = () => $('#proj').click();
$('#btnIptv').onclick = () => rows.length ? exportIptvnator() : toast('لا توجد سيرفرات للتصدير');
$('#proj').onchange = async e => {
  const f = e.target.files[0]; e.target.value='';
  if(!f) return;
  let data; try{ data = JSON.parse(await f.text()); }
  catch(err){ return toast('الملف ليس مشروعاً صالحاً (JSON)'); }
  importProject(data);
};
$('#btnFile').onclick = () => $('#file').click();
async function importXlsx(f){
  msg('جاري قراءة ملف الإكسل واستخراج السيرفرات...');
  try{
    const buf = new Uint8Array(await f.arrayBuffer());
    let bin=''; const CH=0x8000;
    for(let i=0;i<buf.length;i+=CH) bin += String.fromCharCode.apply(null, buf.subarray(i, i+CH));
    const res = await api('/api/import_xlsx', {xlsx_b64: btoa(bin)});
    if(res.accounts && res.accounts.length) importProject(res.accounts);
    else { msg('لم أجد سيرفرات في ملف الإكسل.'); toast('لا سيرفرات في الملف'); }
  }catch(e){ msg('تعذّر قراءة ملف الإكسل.'); toast('تعذّر قراءة الإكسل'); }
}
async function loadFiles(list){
  const files = [...list];
  const xlsxs = files.filter(f => /\.xlsx$/i.test(f.name||''));
  for(const f of xlsxs) await importXlsx(f);
  const rest = files.filter(f => !xlsxs.includes(f));
  const pdfs = rest.filter(f => f.type==='application/pdf' || /\.pdf$/i.test(f.name||''));
  const imgs = rest.filter(f => !pdfs.includes(f) && ((f.type||'').startsWith('image/') || /\.(png|jpe?g|webp|bmp|gif|heic)$/i.test(f.name||'')));
  const txts = rest.filter(f => !imgs.includes(f) && !pdfs.includes(f));
  for(const f of pdfs) await readPdf(f);
  let loadedTxt = false;
  for(const f of txts){
    const t = await f.text();
    if(/\.json$/i.test(f.name||'')){                 // ملف مشروع → استيراد منظّم بالحالات
      try{ const d=JSON.parse(t); if(d && (d.app==='IPTV_Checker' || d.servers || d.playlists || d.kind==='iptvnator-playlist-backup' || Array.isArray(d))){ importProject(d); continue; } }catch(e){}
    }
    $('#inp').value += ($('#inp').value ? '\n' : '') + t; loadedTxt = true;
  }
  if(loadedTxt) toast('تم تحميل الملف');
  if(imgs.length) await ocrFiles(imgs);
}
$('#file').onchange = async e => { const l = [...e.target.files]; e.target.value = ''; await loadFiles(l); };

// ---------------- قراءة ملفات PDF ----------------
let pdfLibP = null;
function loadPdfLib(){
  if(window.pdfjsLib) return Promise.resolve(window.pdfjsLib);
  return pdfLibP || (pdfLibP = new Promise((res, rej) => {
    const sc = document.createElement('script'); sc.src = '/lib/pdf.js';
    sc.onload = () => { try{ window.pdfjsLib.GlobalWorkerOptions.workerSrc = '/lib/pdf.worker.js'; }catch(e){} res(window.pdfjsLib); };
    sc.onerror = () => { pdfLibP = null; rej(new Error('تعذّر تحميل قارئ PDF — يحتاج الإنترنت أول مرة فقط')); };
    document.head.appendChild(sc);
  }));
}
async function readPdf(f){
  msg('جاري قراءة ملف PDF: ' + (f.name||''));
  let lib; try{ lib = await loadPdfLib(); }catch(e){ msg(e.message); return; }
  try{
    const doc = await lib.getDocument({data: new Uint8Array(await f.arrayBuffer())}).promise;
    let text = '', scans = [];
    for(let i = 1; i <= doc.numPages; i++){
      const page = await doc.getPage(i);
      const tc = await page.getTextContent();
      // نص الصفحة سطراً سطراً حسب موضع كل جزء
      const lines = {}; tc.items.forEach(it => { const y = Math.round(it.transform[5]); (lines[y] = lines[y] || []).push(it); });
      const pageText = Object.keys(lines).sort((a,b) => b-a).map(y => lines[y].sort((a,b) => a.transform[4]-b.transform[4]).map(it => it.str).join(' ')).join('\n').trim();
      if(pageText.length > 10) text += '\n' + pageText;
      else {                                                          // صفحة مصوّرة — تُقرأ كصورة
        const vp = page.getViewport({scale: 2}); const c = document.createElement('canvas'); c.width = vp.width; c.height = vp.height;
        await page.render({canvasContext: c.getContext('2d'), viewport: vp}).promise;
        const blob = await new Promise(r => c.toBlob(r, 'image/png'));
        if(blob){ blob.name = `${f.name||'pdf'} — صفحة ${i}`; scans.push(blob); }
      }
    }
    if(text.trim()){ $('#inp').value += ($('#inp').value ? '\n' : '') + `# ---- ${f.name||'PDF'} ----\n` + text.trim(); toast('تمت قراءة ملف PDF'); }
    if(scans.length) await ocrFiles(scans);
    else { const before = rows.length; await doExtract(); msg(`تمت قراءة ${f.name||'PDF'} واستخراج ${rows.length - before} حساب جديد.`); }
  }catch(e){ msg('تعذّرت قراءة ملف PDF: ' + (e.message||e)); }
}

// ---------------- قراءة الصور (OCR) ----------------
let ocrLib = null, ocrBusy = false;
function loadTesseract(){
  if(ocrLib) return ocrLib;
  ocrLib = new Promise((res, rej) => {
    const s = document.createElement('script');
    s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js';
    s.onload = () => res(window.Tesseract);
    s.onerror = () => { ocrLib = null; rej(new Error('تعذر تحميل محرك قراءة الصور — تأكد من اتصال الإنترنت')); };
    document.head.appendChild(s);
  });
  return ocrLib;
}
async function prepImage(file){
  const bmp = await createImageBitmap(file);
  const scale = bmp.width < 1600 ? Math.min(3, 1600 / bmp.width) : Math.min(1, 4000 / bmp.width);
  const c = document.createElement('canvas');
  c.width = Math.round(bmp.width * scale); c.height = Math.round(bmp.height * scale);
  const g = c.getContext('2d', {willReadFrequently:true});
  g.imageSmoothingQuality = 'high'; g.drawImage(bmp, 0, 0, c.width, c.height);
  const im = g.getImageData(0, 0, c.width, c.height), d = im.data; let sum = 0;
  for(let i = 0; i < d.length; i += 4){ const y = 0.299*d[i] + 0.587*d[i+1] + 0.114*d[i+2]; d[i] = d[i+1] = d[i+2] = y; sum += y; }
  if(sum / (d.length/4) < 128) for(let i = 0; i < d.length; i += 4){ d[i] = d[i+1] = d[i+2] = 255 - d[i]; }   // خلفية داكنة → عكس الألوان
  g.putImageData(im, 0, 0);
  return c;
}
function cleanOcr(t){
  // دمج الروابط الطويلة التي انكسرت على سطرين في الصورة
  const src = t.split('\n'), merged = [];
  for(let i = 0; i < src.length; i++){
    let line = src[i];
    while(/https?\s*[:;]/i.test(line) && /[&?=\/_\-.]\s*$/.test(line)){
      let j = i + 1; while(j < src.length && !src[j].trim()) j++;
      if(j < src.length && /^\S+$/.test(src[j].trim()) && !/^https?:/i.test(src[j].trim())){ line = line.trimEnd() + src[j].trim(); i = j; }
      else break;
    }
    merged.push(line);
  }
  return merged.map(line => {
    line = line.replace(/h\s*t\s*t\s*p\s*(s?)\s*[:;]\s*[\/\\|]\s*[\/\\|]\s*/gi, (m, s) => 'http' + s.toLowerCase() + '://');
    const k = line.search(/https?:\/\//i);
    if(k >= 0) line = line.slice(0, k) + line.slice(k).replace(/\s*([\/?&=.:])\s*/g, '$1');
    return line;
  }).join('\n');
}
async function ocrFiles(files){
  if(!files.length) return;
  if(ocrBusy) return toast('جاري قراءة صور أخرى، انتظر قليلاً');
  ocrBusy = true; $('#btnFile').disabled = true;
  let cur = 0;
  try{
    msg('جاري تجهيز قارئ الصور (أول مرة فقط قد يستغرق دقيقة)...');
    const T = await loadTesseract();
    const langs = 'eng';
    const worker = await T.createWorker(langs, 1, {logger: m => {
      if(m.status === 'recognizing text') msg(`جاري قراءة الصورة ${cur} من ${files.length}: ${Math.round(m.progress*100)}%`);
    }});
    await worker.setParameters({preserve_interword_spaces: '1'});
    let all = '';
    for(const f of files){
      cur++;
      try{
        const { data } = await worker.recognize(await prepImage(f));
        all += `\n# ---- ${f.name || 'صورة ' + cur} ----\n` + cleanOcr(data.text || '');
      }catch(e){ all += `\n# ---- تعذرت قراءة ${f.name || 'الصورة'} ----\n`; }
    }
    await worker.terminate();
    $('#inp').value += ($('#inp').value.trim() ? '\n' : '') + all.trim();
    $('#inp').scrollTop = $('#inp').scrollHeight;
    const before = rows.length;
    await doExtract();
    const n = rows.length - before;
    msg(`تمت قراءة ${files.length} صورة واستخراج ${n} حساب جديد. راجع النص في المربع قبل الفحص — القراءة الآلية قد تخلط بين حروف متشابهة مثل O و 0 أو l و I.`);
  }catch(e){ msg(e.message || String(e)); }
  finally{ ocrBusy = false; $('#btnFile').disabled = false; }
}
document.addEventListener('paste', e => {
  const imgs = [...(e.clipboardData?.items || [])].filter(i => i.type.startsWith('image/')).map(i => i.getAsFile()).filter(Boolean);
  if(imgs.length){ e.preventDefault(); ocrFiles(imgs); }
});
let dragN = 0;
document.addEventListener('dragenter', e => { if([...e.dataTransfer.types].includes('Files')){ dragN++; document.body.classList.add('drag'); } });
document.addEventListener('dragleave', () => { if(--dragN <= 0){ dragN = 0; document.body.classList.remove('drag'); } });
document.addEventListener('dragover', e => e.preventDefault());
document.addEventListener('drop', e => { e.preventDefault(); dragN = 0; document.body.classList.remove('drag'); if(e.dataTransfer.files.length) loadFiles(e.dataTransfer.files); });
$('#sort').onchange = () => { render(); saveNow(); };
$('#q').oninput = scheduleRender;
$('#stats').onclick = e => { const s = e.target.closest('.stat'); if(s){ filter = s.dataset.f; computeDup(); dropHiddenSel(); render(); } };

// ---------------- البروكسي ----------------
try{ $('#proxy').value = window.__PROXY__ || ''; }catch(e){}
const proxyChip = () => { $('#proxyChip').style.display = window.__PROXY__ ? '' : 'none'; };
if(window.__PROXY__) $('#proxyMsg').textContent = 'البروكسي مُفعّل عند بدء التشغيل.';
proxyChip();
async function setProxy(url){
  $('#btnProxy').disabled = true;
  $('#proxyMsg').textContent = url ? 'جاري تطبيق البروكسي واختباره...' : 'جاري إيقاف البروكسي...';
  try{
    const r = await api('/api/proxy', {url});
    if(r.ok){ window.__PROXY__ = url; proxyChip();
      if(!url) $('#proxyMsg').textContent = '✅ تم إيقاف البروكسي — الاتصال مباشر.';
      else $('#proxyMsg').textContent = '✅ البروكسي يعمل' + (r.ip ? ' — عنوانك الظاهر: ' + r.ip : ' (مُفعّل، لكن تعذّر جلب العنوان للتأكد)');
    } else $('#proxyMsg').textContent = '⚠️ ' + (r.reason || 'تعذّر تطبيق البروكسي');
  }catch(e){ $('#proxyMsg').textContent = 'تعذّر الاتصال بالأداة.'; }
  finally{ $('#btnProxy').disabled = false; }
}
$('#btnProxy').onclick = () => setProxy($('#proxy').value.trim());
$('#btnProxyOff').onclick = () => { $('#proxy').value=''; setProxy(''); };
$('#btnAuto').onclick = async () => {
  $('#btnAuto').disabled = true; $('#btnProxy').disabled = true;
  $('#proxyMsg').textContent = '🔎 جاري البحث عن بروكسي يعمل واختباره... قد يستغرق حتى دقيقة.';
  try{
    const r = await api('/api/autoproxy', {country: $('#proxyCC').value});
    if(r.ok){
      $('#proxy').value = r.proxy; window.__PROXY__ = r.proxy; proxyChip();
      $('#proxyMsg').textContent = `✅ تم العثور على بروكسي يعمل: ${r.proxy}` +
        (r.country ? ` — الدولة: ${r.country}` : '') + (r.ip ? ` — عنوانك الظاهر: ${r.ip}` : '');
    } else $('#proxyMsg').textContent = '⚠️ ' + (r.reason || 'لم أعثر على بروكسي');
  }catch(e){ $('#proxyMsg').textContent = 'تعذّر الاتصال بالأداة.'; }
  finally{ $('#btnAuto').disabled = false; $('#btnProxy').disabled = false; }
};

// ---------------- المشغّل والمعاينة ----------------
function loadScript(src){ return new Promise((res,rej)=>{ const s=document.createElement('script'); s.src=src; s.onload=res; s.onerror=()=>rej(new Error('تعذر تحميل مكتبة المشغّل — تأكد من الإنترنت لأول مرة فقط')); document.head.appendChild(s); }); }
let mpegtsP=null, hlsP=null;
const ensureMpegts = () => window.mpegts ? Promise.resolve() : (mpegtsP || (mpegtsP = loadScript('/lib/mpegts.js').catch(e=>{ mpegtsP=null; throw e; })));
const ensureHls = () => window.Hls ? Promise.resolve() : (hlsP || (hlsP = loadScript('/lib/hls.js').catch(e=>{ hlsP=null; throw e; })));
const KPATH = {live:'live', vod:'movie', series:'series'};
const RH = 34;
const PVC = {};                       // ذاكرة مؤقتة للقوائم لكل سيرفر
let pv = null, pvTimers = {};
const sk = () => favKey(pv.r);
const kindOf = it => (it && it.kind) || (pv.view==='episodes' ? 'series' : (pv.tab==='fav'||pv.tab==='recent') ? 'live' : pv.tab);
const itemKey = it => it.ou || it.cmd || (kindOf(it)+':'+it.id);
const tabKinds = () => pv.myMode ? ['my'] : ((pv.type==='xtream') ? ['live','vod','series','fav','recent','all'] : ['live','fav','recent']).concat(pv.results ? ['res'] : []);
// المجموعات المخفية لكل سيرفر — تُقرأ أول مرة من userState القادم من iptvnator
function hiddenOf(r){
  if(!r) return {live:[], vod:[], series:[]};
  if(!r.hiddenCats){
    const h = {live:[], vod:[], series:[]}, us = r.userState || {}, KT = {live:'live', movies:'vod', movie:'vod', vod:'vod', series:'series'};
    (us.hiddenCategories || []).forEach(x => { if(x && x.xtreamId != null && KT[x.categoryType]) h[KT[x.categoryType]].push(String(x.xtreamId)); });
    (us.hiddenGroupTitles || []).forEach(t => { if(t) h.live.push(String(t)); });
    r.hiddenCats = h;
  }
  return r.hiddenCats;
}
const hidSet = k => new Set((hiddenOf(pv && pv.r)[k]) || []);
const jnorm = t => String(t||'').toLowerCase().replace(/[أإآ]/g,'ا').replace(/ة/g,'ه').replace(/ى/g,'ي').replace(/[^0-9a-z\u0621-\u064a]+/g,'');
const isFolder = it => pv.view==='list' && (pv.tab==='series' || ((pv.tab==='all' || pv.tab==='res') && it.kind==='series'));

async function regSrv(r){
  const t = r.type||'xtream';
  const o = await api('/api/reg', {type:t, host: t==='stalker'?(r.portal||r.host): t==='m3u'?(r.m3uurl||r.host): hostOf(r),
    username:r.username||'', password:r.password||'', mac:r.mac||(t==='stalker'?r.username:''), proxy:proxyOf(r), ua:r.ua||''});
  return o.s;
}
// it.px: القناة تُعرض الآن من سيرفر بديل (انتقال تلقائي)، أما القائمة فتبقى للسيرفر الأصلي
const px = it => it && it.px || pv;
function surl(it, ext){
  const p = px(it), b = `t=${window.__TOKEN__}&s=${p.sid}`;
  if(p.type==='m3u') return `/relay?${b}&u=${encodeURIComponent(it.ou)}`;
  if(p.type==='stalker') return `/stream?${b}&cmd=${encodeURIComponent(it.cmd)}`;
  return `/stream?${b}&kind=${kindOf(it)}&id=${encodeURIComponent(it.id)}&ext=${ext||it.ext||'ts'}`;
}
function directUrl(it){
  const p = px(it), r = p.r;
  if(p.type==='m3u') return it.ou;
  if(p.type==='stalker') return '';
  return `${hostOf(r)}/${KPATH[kindOf(it)]}/${encodeURIComponent(r.username)}/${encodeURIComponent(r.password)}/${it.id}.${it.ext||'ts'}`;
}
function attemptsOf(it){
  const k = kindOf(it);
  if(px(it).type!=='xtream') return [{ext:''}];
  if(k==='live'){ const a=[{ext:it.ext||'ts'}]; if((it.ext||'ts')!=='m3u8') a.push({ext:'m3u8'}); return a; }
  return [{ext:it.ext||'mp4'}];
}
const pvMsg = t => $('#pvMsg').textContent = t;
const pvLoad = on => $('#pvWrap').classList.toggle('ld', !!on);              // اللوجو المتحرك فوق الفيديو أثناء التحميل
const pvWait = (fn, ms) => { pvLoad(true); return setTimeout(fn, ms); };     // إعادة محاولة قادمة: ما زلنا نحمّل

function pvStop(keepTimers){
  const v=$('#pvVideo');
  if(pv){ if(pv.player){ try{pv.player.destroy();}catch(e){} pv.player=null; } if(pv.hls){ try{pv.hls.destroy();}catch(e){} pv.hls=null; } }
  pvLoad(false); try{ v.pause(); v.removeAttribute('src'); v.load(); }catch(e){}
  Object.values(pvTimers).forEach(clearTimeout); Object.values(pvTimers).forEach(clearInterval); pvTimers = {};
  v.onerror = v.onplaying = v.onloadedmetadata = v.ontimeupdate = v.onended = v.onstalled = v.onpause = v.onplay = null; try{ v.playbackRate = 1; }catch(e){}
}
function pvClose(){
  PK = null; pkBar();
  if(pv && pv.myMode) myLeave();
  try{ if(document.fullscreenElement) document.exitFullscreen(); }catch(e){}
  pvStop(); keepAwake(false); $('#ov').classList.remove('on'); pv = null; $('#pvStats').classList.remove('on'); saveSoon();
}

// ---- بيانات القوائم ----
function parseM3u(text){
  const items = [], cats = {}; let cur = null, n = 0;
  for(const raw of text.split(/\r?\n/)){
    const line = raw.trim(); if(!line) continue;
    if(line.startsWith('#EXTINF')){
      const g = (line.match(/group-title="([^"]*)"/i)||[])[1] || '';
      const logo = (line.match(/tvg-logo="([^"]*)"/i)||[])[1] || '';
      const nm = line.includes(',') ? line.slice(line.lastIndexOf(',')+1).trim() : '';
      cur = {name:nm || (line.match(/tvg-name="([^"]*)"/i)||[])[1] || ('#'+(n+1)), cat:g, icon:logo};
    } else if(!line.startsWith('#')){
      let u = line;
      if(u.startsWith('/relay?')){ try{ u = decodeURIComponent((u.match(/[?&]u=([^&]*)/)||[])[1] || ''); }catch(e){} }
      if(!u) continue;
      const it = Object.assign({id:++n, ou:u}, cur || {name:'#'+n, cat:'', icon:''});
      items.push(it); if(it.cat) cats[it.cat] = it.cat; cur = null;
    }
  }
  return {cats, items};
}
async function loadContent(force){
  const r = pv.r, c = PVC[sk()];
  if(c && !force){ pv.data = c; return ''; }
  const data = {live:{cats:{},items:[],loaded:true}, vod:{cats:{},items:[],loaded:false}, series:{cats:{},items:[],loaded:false}};
  let err = '';
  if(pv.type==='xtream'){
    const res = await api('/api/content', {host:hostOf(r), username:r.username, password:r.password, proxy:proxyOf(r), ua:r.ua||'', force:!!force});
    pv.cachedAt = res.cached_at || 0;
    data.live = {cats:(res.live||{}).cats||{}, items:(res.live||{}).items||[], loaded:true};
    data.vod.cats = (res.vod||{}).cats||{}; data.series.cats = (res.series||{}).cats||{};
    err = res.error || '';
  } else if(pv.type==='stalker'){
    const res = await api('/api/stalker', {portal:r.portal||r.host, mac:r.mac||r.username, proxy:proxyOf(r), ua:r.ua||'', force:!!force});
    pv.cachedAt = res.cached_at || 0;
    data.live = {cats:res.cats||{}, items:res.items||[], loaded:true}; err = res.error || '';
  } else {
    const resp = await fetch(`/relay?t=${window.__TOKEN__}&s=${pv.sid}&u=${encodeURIComponent(r.m3uurl||r.host)}`);
    if(!resp.ok) err = 'تعذر جلب ملف M3U (رمز '+resp.status+')';
    else { const p = parseM3u(await resp.text()); data.live = {cats:p.cats, items:p.items, loaded:true}; if(!p.items.length) err = 'الملف لا يحتوي قنوات'; }
  }
  if(!err || data.live.items.length) PVC[sk()] = data;
  pv.data = data; return err;
}
async function ensureLoaded(k){
  if(!pv.data[k] || pv.data[k].loaded || pv.type!=='xtream') return;
  pvMsg(k==='vod' ? 'جاري تحميل الأفلام (مرة واحدة)...' : 'جاري تحميل المسلسلات (مرة واحدة)...');
  try{
    const res = await api('/api/streams', {host:hostOf(pv.r), username:pv.r.username, password:pv.r.password, kind:k, proxy:proxyOf(pv.r), ua:pv.r.ua||'', force:!!pv.forceLists});
    pv.data[k].items = res.items || []; pv.data[k].loaded = true;
    pvMsg(res.error ? ('تعذّر التحميل: '+res.error) : `${pv.data[k].items.length} عنصر — اختر واحداً.`);
  }catch(e){ pvMsg('تعذّر تحميل هذا القسم.'); }
}
function tabLabels(){
  const base = {my:'📺 قنواتي', live:'📺 مباشر',vod:'🎬 أفلام',series:'📂 مسلسلات',fav:'⭐',recent:'🕘',all:'🔎 الكل',res:'📋 النتائج'};
  const kinds = tabKinds();
  [...$('#pvTabs').children].forEach(b => {
    const k = b.dataset.k; b.style.display = kinds.includes(k) ? '' : 'none';
    let n = ''; if(pv && pv.data && pv.data[k] && pv.data[k].loaded) n = ` (${pv.data[k].items.length})`;
    if(k==='my') n = ` (${(UI.my||[]).length})`;
    if(k==='fav' && !pv.myMode) n = ` (${(UI.favs[sk()]||[]).length})`;
    if(k==='res') n = ` (${(pv && pv.results || []).length})`;
    b.textContent = base[k] + n;
  });
}

// ---- فتح المشغّل ----
async function openPlayer(r, keep){
  migrateFavs(r);
  pvStop(); if(pv && pv.myMode) myLeave();
  const t = r.type||'xtream';
  pv = {r, type:t, sid:'', results:(keep && keep.results) ? keep.results.map(m => Object.assign({}, m, {kind:m.kind||'live'})) : null, tab:'live', view:'list', curSeries:null, episodes:[], cur:null, list:[], data:null, player:null, hls:null,
        tries:0, att:0, started:false, txTried:false, forceTx:false, mode:''};
  keep = keep || {};
  $('#pvHost').textContent = (r.title || defaultName(r.host)) + (r.username ? ' — ' + r.username : '');
  $('#pvBack').style.display='none'; $('#pvQ').value = keep.q || ''; $('#pvInfo').innerHTML=''; $('#pvSp').innerHTML=''; $('#pvSp').style.height='0';
  $('#pvCat').innerHTML = '<option value="">كل التصنيفات</option>';
  const okRows = rows.filter(x => x===r || grp(x.state)==='ok');
  $('#pvSrv').innerHTML = okRows.map(x => `<option value="${x.id}" ${x===r?'selected':''}>${esc((x.title||defaultName(x.host)) + (x.username?' · '+x.username:''))}</option>`).join('');
  $('#pvTx').style.display = CAPS.ffmpeg ? '' : 'none';
  $('#ov').classList.add('on');
  pvMsg('جاري تجهيز الاتصال...');
  try{ pv.sid = await regSrv(r); }catch(e){ pvMsg('تعذر تجهيز السيرفر.'); return; }
  if(!pv) return;
  pv.data = null; tabLabels();
  const t0 = Date.now(), me = pv;
  const tick = () => { if(pv===me && !pv.data) pvMsg(`جاري جلب القنوات من السيرفر... ${Math.round((Date.now()-t0)/1000)} ث (القوائم الكبيرة تأخذ وقتاً في أول مرة فقط، ثم تُحفظ)`); };
  tick(); const tmr = setInterval(tick, 1000);
  let err = '';
  try{ err = await loadContent(false); }catch(e){ err = 'تعذر جلب المحتوى من السيرفر.'; }
  clearInterval(tmr);
  if(!pv || pv!==me) return;
  if(!pv.data) pv.data = {live:{cats:{},items:[],loaded:true}, vod:{cats:{},items:[],loaded:false}, series:{cats:{},items:[],loaded:false}};
  try{ tabLabels(); await switchTab(pv.results ? 'res' : 'live', keep); }
  catch(e){ pvMsg('تعذّر عرض القائمة: ' + (e && e.message || e) + ' — اضغط 🔄'); return; }
  const nL = pv.data.live.items.length;
  const cnote = pv.cachedAt ? ` (من الذاكرة المحفوظة — ${new Date(pv.cachedAt*1000).toLocaleString()}، اضغط 🔄 للتحديث)` : '';
  pvMsg(nL ? `جاهز — ${nL} قناة.${t==='xtream'?' الأفلام والمسلسلات تُحمَّل عند فتح قسمها.':''}${cnote}` : (err ? ('تعذر جلب البث: '+err) : 'لا قنوات.'));
}
function fillCats(keepName){
  const sel = $('#pvCat');
  const cats = (pv.data && pv.data[pv.tab] && pv.data[pv.tab].cats) || {};
  const hs = hidSet(pv.tab);
  sel.innerHTML = '<option value="">كل التصنيفات</option>' + Object.entries(cats).filter(([id]) => !hs.has(String(id))).map(([id,n])=>`<option value="${esc(id)}">${esc(n||id)}</option>`).join('');
  sel.style.display = (pv.tab==='fav'||pv.tab==='recent'||pv.tab==='all'||pv.tab==='res'||pv.view==='episodes') ? 'none' : '';
  if(keepName){ const o = [...sel.options].find(o => o.textContent===keepName); if(o) sel.value = o.value; }
}
async function switchTab(k, keep){
  pv.tab = k; pv.view = 'list'; pv.curSeries = null;
  $('#pvBack').style.display='none';
  [...$('#pvTabs').children].forEach(t=>t.classList.toggle('sel', t.dataset.k===k));
  if(!(keep && keep.q!=null)) $('#pvQ').value='';
  fillCats(keep && keep.catName);
  buildList();
  if(k==='vod' || k==='series'){ await ensureLoaded(k); if(pv && pv.tab===k){ fillCats(keep && keep.catName); buildList(); tabLabels(); } }
  if(k==='all'){
    $('#pvQ').focus();
    await ensureLoaded('vod'); if(pv && pv.tab==='all') await ensureLoaded('series');
    if(pv && pv.tab==='all'){ buildList(); tabLabels(); pvMsg('اكتب اسم قناة أو فيلم أو مسلسل للبحث فيها كلها.'); }
  }
}
function curItems(){
  if(pv.myMode) return myShown().map(c => ({id:'my'+c.id, my:c.id, kind:'live', name:c.name, icon:c.icon||'', n:mySources(c).length, g:$('#pvCat').value ? '' : (c.grps||[]).join('، ')}));
  if(pv.view==='episodes') return pv.episodes;
  if(pv.tab==='fav') return UI.favs[sk()] || [];
  if(pv.tab==='recent') return UI.recents[sk()] || [];
  return (pv.data[pv.tab]||{items:[]}).items;
}
// ---- قائمة افتراضية (تُرسم الصفوف الظاهرة فقط) ----
function buildList(){
  const q = $('#pvQ').value.trim().toLowerCase(), cat = $('#pvCat').value;
  const qn = jnorm(q);
  let out = [];
  if(pv.tab==='res' && pv.view==='list'){                 // نتائج البحث في الجدول — كلها معاً
    const groups = {live:[], vod:[], series:[]};
    (pv.results||[]).forEach(c => { if(!qn || jnorm(c.name).includes(qn)) (groups[c.kind] || groups.live).push(c); });
    for(const [k, lbl] of [['live','📺 القنوات'],['vod','🎬 الأفلام'],['series','📂 المسلسلات']]){
      if(!groups[k].length) continue;
      out.push({h:true, text:`${lbl} (${groups[k].length})`});
      groups[k].forEach(c => out.push({it:c}));
    }
    pv.list = out;
    $('#pvSp').style.height = (out.length*RH)+'px';
    $('#pvEmpty').textContent = out.length ? '' : 'لا يوجد شيء مطابق.';
    drawVirtual(); return;
  }
  if(pv.tab==='all' && pv.view==='list'){                 // بحث شامل: مباشر + أفلام + مسلسلات
    if(qn.length >= 2){
      for(const [k, lbl] of [['live','📺 القنوات'],['vod','🎬 الأفلام'],['series','📂 المسلسلات']]){
        const d = pv.data[k]; if(!d || !d.items) continue;
        const hs = hidSet(k);
        const hits = d.items.filter(c => !hs.has(String(c.cat)) && jnorm(c.name).includes(qn));
        if(!hits.length) continue;
        out.push({h:true, text:`${lbl} (${hits.length})`});
        hits.slice(0, 500).forEach(c => out.push({it:Object.assign({}, c, {kind:k})}));
      }
    }
    pv.list = out;
    $('#pvSp').style.height = (out.length*RH)+'px';
    $('#pvEmpty').textContent = out.length ? '' : (qn.length < 2 ? 'اكتب حرفين على الأقل للبحث في كل المحتوى.' : 'لا يوجد شيء مطابق.');
    drawVirtual(); return;
  }
  let items = curItems();
  if(pv.view==='list' && (pv.tab==='live'||pv.tab==='vod'||pv.tab==='series')){
    const hs = hidSet(pv.tab); if(hs.size) items = items.filter(c => !hs.has(String(c.cat)));   // المجموعات المخفية
    if(cat) items = items.filter(c => String(c.cat)===cat);
  }
  if(q) items = items.filter(c => (c.name||'').toLowerCase().includes(q) || (qn && jnorm(c.name).includes(qn)));
  if(pv.view==='episodes'){
    let last = null;
    for(const e of items){ if(e.season!==last){ last = e.season; out.push({h:true, text:'الموسم '+e.season}); } out.push({it:e}); }
  } else out = items.map(it => ({it}));
  pv.list = out;
  $('#pvSp').style.height = (out.length*RH)+'px';
  $('#pvEmpty').textContent = out.length ? '' : (pv.tab==='fav' ? 'لا توجد مفضلة بعد — اضغط ☆ أثناء التشغيل.' : pv.tab==='recent' ? 'لا يوجد سجل مشاهدة بعد.' : pv.myMode && !q ? myEmpty() : 'لا يوجد شيء مطابق.');
  drawVirtual();
}
const isFav = it => { it = it.base || it; return !it.my && (UI.favs[sk()]||[]).some(x => itemKey(x)===itemKey(it) && kindOf(x)===kindOf(it)); };
const sameItem = (a, b) => { a = a.base || a; b = b.base || b; return (a.my || b.my) ? a.my===b.my : itemKey(a)===itemKey(b) && kindOf(a)===kindOf(b); };
let vdQ = false, PK = null;                                    // PK: وضع تحديد عدة قنوات
function drawVirtual(){
  if(!pv) return;
  const box = $('#pvChs'), top = box.scrollTop, h = box.clientHeight || 320;
  const a = Math.max(0, Math.floor(top/RH)-8), b = Math.min(pv.list.length, Math.ceil((top+h)/RH)+8);
  let html = ''; pkBar();
  const KI = {live:'📺 ', vod:'🎬 ', series:'📂 '};
  for(let i=a;i<b;i++){
    const e = pv.list[i];
    if(e.h){ html += `<div class="ch hdr" style="top:${i*RH}px">${esc(e.text)}</div>`; continue; }
    const it = e.it, folder = isFolder(it), sel = pv.cur && sameItem(pv.cur, it) && !folder;
    const pre = (pv.tab==='all' || pv.tab==='res') && pv.view==='list' ? (KI[it.kind]||'') : (folder ? '📂 ' : '');
    const can = PK && canPick(it), on = can && PK.map.has(pkKey(it));
    html += `<div class="ch ${sel?'sel':''} ${on?'pkd':''} ${PK && !can?'nopk':''}" style="top:${i*RH}px" data-i="${i}">${can?`<span class="pk">${on?'☑':'☐'}</span>`:''}${it.icon?`<img loading="lazy" src="${esc(it.icon)}" onerror="this.remove()" alt="">`:''}<span class="tx">${pre}${it.num&&pv.view==='episodes'?esc(it.num)+'. ':''}${esc(it.name)}</span>${isFav(it)?'<span class="rt">★</span>':''}${it.rating?`<span class="rt">${esc(it.rating)}</span>`:''}${it.my&&it.g?`<span class="rt gt" title="${esc(it.g)}">${esc(it.g)}</span>`:''}${it.my?`<span class="rt" style="color:${it.n?'var(--mute)':'var(--bad)'}" title="عدد المصادر المتاحة">${it.n||'لا يوجد'}</span>`:''}</div>`;
  }
  $('#pvSp').innerHTML = html;
}
$('#pvChs').addEventListener('scroll', () => { if(vdQ) return; vdQ = true; requestAnimationFrame(()=>{ vdQ=false; drawVirtual(); }); });

async function onItemClick(i, ev){
  const e = pv.list[i]; if(!e || e.h) return;
  const it = e.it;
  if(PK && (canPick(it) || !isFolder(it))) return pkToggle(i, ev);
  if(pv.myMode) return playMy(it.my);
  if(isFolder(it)){
    pv.allQ = $('#pvQ').value;
    pv.curSeries = it; pvMsg('جاري جلب حلقات: '+it.name);
    let res; try{ res = await api('/api/series', {host:hostOf(pv.r), username:pv.r.username, password:pv.r.password, series_id:it.id, proxy:proxyOf(pv.r), ua:pv.r.ua||''}); }
    catch(x){ pvMsg('تعذر جلب الحلقات.'); return; }
    if(!pv) return;
    pv.episodes = (res.episodes||[]).map(x => Object.assign({}, x, {kind:'series'})); pv.view = 'episodes';
    $('#pvBack').style.display=''; $('#pvCat').style.display='none'; $('#pvQ').value=''; $('#pvChs').scrollTop = 0;
    showInfo(res.info, it.name);
    pvMsg(pv.episodes.length ? `${it.name} — ${pv.episodes.length} حلقة، اختر واحدة.` : (res.error || 'لا توجد حلقات لهذا المسلسل.'));
    buildList(); return;
  }
  playItem(it);
}
function showInfo(info, title, extraHtml){
  info = info || {};
  const meta = [info.year, info.genre, info.rating ? '⭐ '+info.rating : '', info.duration].filter(Boolean).map(esc).join(' · ');
  $('#pvInfo').innerHTML = (title||info.plot||extraHtml) ? `${info.cover?`<img src="${esc(info.cover)}" onerror="this.remove()" alt="">`:''}<div><b>${esc(title||'')}</b><div class="small">${meta}</div><div class="pt">${esc(info.plot||'')}</div>${extraHtml||''}</div>` : '';
}

// ---- التشغيل ----
function addRecent(it){
  const k = sk(); const l = (UI.recents[k] = UI.recents[k] || []);
  const x = Object.assign({}, it, {kind:kindOf(it)});
  const i = l.findIndex(y => itemKey(y)===itemKey(x)); if(i>=0) l.splice(i,1);
  l.unshift(x); if(l.length>30) l.length = 30; saveSoon();
}
function updateFavBtn(){
  $('#pvMyAdd').style.display = pv && !pv.myMode && pv.cur && isLiveItem(pv.cur) ? '' : 'none';
  $('#pvFav').textContent = (pv && pv.cur && isFav(pv.cur)) ? '★' : '☆'; }
function toggleFav(){
  if(!(pv && pv.cur)) return toast('اختر عنصراً أولاً');
  const k = sk(); const l = (UI.favs[k] = UI.favs[k] || []); const it = pv.cur.base || pv.cur;
  const i = l.findIndex(y => itemKey(y)===itemKey(it) && kindOf(y)===kindOf(it));
  if(i>=0) l.splice(i,1); else l.unshift(Object.assign({}, it, {kind:kindOf(it)}));
  updateFavBtn(); tabLabels(); if(pv.tab==='fav') buildList(); else drawVirtual(); saveSoon();
}
async function playItem(it, opts){
  if(!pv) return;
  opts = opts || {};
  pvStop();
  pv.cur = it; pv.tries = 0; pv.att = 0; pv.started = false; pv.played = 0; pv.badAt = 0; pv.hadStall = false; pv.again = false; pv.decErr = 0; pv.resumeAt = 0; pv.base = 0; pv.recovering = false; pv.txTried = false; pv.forceTx = !!opts.tx; pv.noDirect = false; pv.runOk = 0; pv.curIdx = pv.list.findIndex(e => e.it && !e.h && sameItem(e.it, it));
  if(!it.my){ if(!(pv.my && pv.my.auto && (it.base || it)===pv.my.it)) pv.my = null; if(!it.base) addRecent(it); }
  if(!pv.myMode) $('#pvHost').textContent = it.px ? '🔀 ' + nameOf(it.px.r) : nameOf(pv.r) + (pv.r.username ? ' — ' + pv.r.username : '');
  drawVirtual(); updateFavBtn(); loadExtra(it);
  startAttempt(it);
}
async function loadExtra(it){
  const k = kindOf(it), r = px(it).r, mine = it;
  $('#pvInfo').innerHTML = '';
  if(px(it).type!=='xtream') { showInfo({}, it.name); return; }
  try{
    if(k==='live'){
      showInfo({}, it.name);
      const e = await api('/api/epg', {host:hostOf(r), username:r.username, password:r.password, stream_id:it.id, proxy:proxyOf(r), ua:r.ua||''});
      if(!pv || pv.cur!==mine) return;
      const now = Date.now()/1000, items = (e.items||[]).filter(x => x.end>now).sort((a,b)=>a.start-b.start);
      const hm = t => new Date(t*1000).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});
      const cur = items.find(x => x.start<=now), nxt = items.find(x => x.start>now);
      const html = (cur ? `<div class="small">▶ الآن: <b>${esc(cur.title)}</b> (${hm(cur.start)}–${hm(cur.end)})</div>` : '') + (nxt ? `<div class="small">⏭ التالي: ${esc(nxt.title)} (${hm(nxt.start)})</div>` : '');
      if(html) showInfo({}, it.name, html);
    } else if(k==='vod'){
      const v = await api('/api/vodinfo', {host:hostOf(r), username:r.username, password:r.password, vod_id:it.id, proxy:proxyOf(r), ua:r.ua||''});
      if(!pv || pv.cur!==mine) return;
      showInfo(v.info, it.name);
    } else if(pv.curSeries && it.plot){ showInfo({cover:it.img, plot:it.plot, duration:it.dur}, it.name); }
  }catch(e){}
}
function isHlsUrl(it, att){ return att.ext==='m3u8' || (px(it).type==='m3u' && /\.m3u8?(\?|$)/i.test(it.ou||'')); }
// رابط فيلم داخل قائمة M3U (ليس بثاً حياً)
const isLiveItem = it => kindOf(it)==='live' && !(px(it).type==='m3u' && /\/(movie|series)\/|\.(mp4|mkv|avi|mov|m4v|webm|mpe?g|wmv)(\?|$)/i.test(it.ou||''));
function bufAhead(v){
  try{ const t = v.currentTime, b = v.buffered; for(let i=0;i<b.length;i++) if(b.start(i) <= t+0.15 && b.end(i) > t) return b.end(i)-t; }catch(e){}
  return 0;
}
// تجمّدت الصورة رغم وصول البيانات: تجاوز الفجوة
function nudge(v){
  try{
    const t = v.currentTime, b = v.buffered;
    for(let i=0;i<b.length;i++) if(b.start(i) > t && b.start(i)-t < 15){ v.currentTime = b.start(i)+0.05; return; }
    if(bufAhead(v) > 0.6) v.currentTime = t+0.2;
  }catch(e){}
}
let wakeLk = null;
async function keepAwake(on){          // لا تطفأ الشاشة أثناء المشاهدة
  try{
    if(on){ if(!wakeLk && navigator.wakeLock){ wakeLk = await navigator.wakeLock.request('screen'); wakeLk.addEventListener('release', () => { wakeLk = null; }); } }
    else if(wakeLk){ const w = wakeLk; wakeLk = null; await w.release(); }
  }catch(e){}
}
async function startAttempt(it){
  if(!pv || pv.cur!==it) return;
  const v = $('#pvVideo'), live = isLiveItem(it);
  const atts = attemptsOf(it), att = atts[Math.min(pv.att, atts.length-1)];
  const url = surl(it, att.ext) + (pv.again || pv.played ? '&rs=1' : '');      // rs: كان يعمل قبل قليل — اصبر على رفض مؤقت
  pv.recovering = false; pv.parked = false; pv.started = false; pvLoad(true);
  v.volume = UI.vol ?? 1;
  v.onplaying = () => { pv.started = true; pvLoad(false); clearTimeout(pvTimers.start); clearTimeout(pvTimers.park); keepAwake(true); pvMsg('يعمل: '+(it.name||'')); };
  v.onerror = () => {
    if(!pv || pv.cur!==it || pv.recovering) return;
    if(pv.played < 3 && pv.mode==='vod-direct'){                       // فشل المباشر — عبر الوسيط (ومن نفس الموضع إن كان قد بدأ)
      const was = pv.started; pv.noDirect = true; if(was){ pv.resumeAt = v.currentTime; pv.again = true; }
      pvStop(); if(!was) return startAttempt(it);
      pvTimers.re = pvWait(() => { if(pv && pv.cur===it) startAttempt(it); }, 800); return;
    }
    const c = v.error && v.error.code;
    if(pv.played >= 3){                                     // كان يعمل: استكمل من نفس الموضع ولا تعتبرها مشكلة ترميز
      if(c===3) pv.decErr++;
      if(pv.decErr >= 4 && !pv.txTried && !pv.forceTx && CAPS.ffmpeg) return onDecodeFail(it, att, url);
      return onFail(it, 'error'+(c||''));
    }
    if((c===3 || c===4) && !live && !pv.started && !pv.forceTx){          // قبل اعتبارها مشكلة ترميز: هل رفض السيرفر الملف أصلاً؟
      fetch(url+'&probe=1').then(r => r.json()).then(d => {
        if(!pv || pv.cur!==it) return;
        if(d && (d.status===200 || d.status===206) && d.kind!=='html') onDecodeFail(it, att, url);
        else onFail(it, 'http:'+(d && d.status));
      }).catch(() => onFail(it, 'error'));
      return;
    }
    if(c===3 || c===4) onDecodeFail(it, att, url); else onFail(it, 'error'); };
  v.onended = () => {
    if(!pv || pv.cur!==it) return;
    const d = v.duration, done = isFinite(d) && d > 0 && v.currentTime >= d-30;
    if(live ? !(pv.mode==='hls' && done) : (isFinite(d) && !done)) onFail(it, 'ended'); else keepAwake(false);
  };
  v.onloadedmetadata = () => {
    if(live || pv.forceTx) return;
    if(pv.resumeAt > 1){ const p = pv.resumeAt; pv.resumeAt = 0; try{ v.currentTime = p; }catch(e){} } else if(!pv.played) resumeTo(it);
  };
  v.ontimeupdate = () => { if(!live) saveResume(it); };
  v.onpause = () => {                                       // إيقاف مؤقت طويل للبث الحي: حرر الاتصال، ثم عُد للبث عند الضغط على تشغيل
    clearTimeout(pvTimers.park); if(!live || v.ended) return;
    pvTimers.park = setTimeout(() => {
      if(!pv || pv.cur!==it || !v.paused || !pv.started || pv.recovering) return;
      pvStop(); pv.parked = true; keepAwake(false); pvMsg('إيقاف مؤقت — اضغط ▶ للعودة إلى البث.');
      v.onplay = () => { if(pv && pv.cur===it && pv.parked){ v.onplay = null; startAttempt(it); } };
    }, 60000);
  };
  clearInterval(pvTimers.watch); let lastT = -1, still = 0, told = false, nudged = 0;
  pvTimers.watch = setInterval(() => {                       // مراقبة التجمّد
    if(!pv || pv.cur!==it || !pv.started || pv.recovering) return;
    if(v.paused){ lastT = v.currentTime; still = 0; if(told) pvLoad(false); return; }
    const ahead = bufAhead(v);
    if(Math.abs(v.currentTime-lastT) >= (nudged ? 0.6 : 0.01)){
      lastT = v.currentTime; still = 0; nudged = 0; pv.played++; pv.runOk = (pv.runOk||0)+1;
      if(pv.runOk === 10 && live){ if(canHop(it)) myGood(); else if(!it.my) autoFind(it); }
      if(pv.runOk >= 20){ pv.tries = 0; pv.badAt = 0; if(pv.runOk % 300 === 0) pv.decErr = 0; }
      if(told){ told = false; pvLoad(false); pvMsg('يعمل: '+(it.name||'')); }
      if(live && pv.mode!=='hls'){                          // مخزون صغير: إبطاء غير ملحوظ حتى يتكوّن مخزون يغطي أي انقطاع
        const top = pv.hadStall ? 8 : 3, want = v.playbackRate < 1 ? (ahead > top ? 1 : 0.96) : (ahead < top*0.55 ? 0.96 : 1);
        if(Math.abs(v.playbackRate-want) > 0.001) v.playbackRate = want;
      }
      return;
    }
    still++; pv.runOk = 0; if(still > 1) pv.hadStall = true;
    if((pv.mode==='mpegts' || /^transcode/.test(pv.mode) || pv.mode==='hls') && (ahead > 0.6 || v.buffered.length > 1) && still % 3 === 0 && nudged < 4){ nudged++; nudge(v); lastT = v.currentTime; }
    if(still === 3 && ahead < 0.6){ told = true; pvLoad(true); pvMsg('⏳ السيرفر توقف عن الإرسال — جاري إعادة الوصل تلقائياً...'); }
    const lim = canHop(it) && myOthers() ? 9 : ahead > 1 ? 16 : pv.mode==='vod-direct' ? (v.seeking ? 15 : 8) : pv.mode==='hls' ? 40 : live ? 45 : 65;
    if(still >= lim){ still = 0; onFail(it, 'stall'); }
  }, 1000);
  clearTimeout(pvTimers.start);
  const direct = !live && pv.type==='xtream' && !proxyOf(pv.r) && !pv.r.ua && !pv.noDirect && !pv.forceTx;
  let extended = false;
  const onTimeout = () => {
    if(!(pv && pv.cur===it && !pv.started)) return;
    const gotData = v.readyState >= 2 || (v.buffered && v.buffered.length) || (pv.player && pv.player.statisticsInfo && pv.player.statisticsInfo.speed > 0);
    if(gotData && !extended){ extended = true; pvTimers.start = setTimeout(onTimeout, canHop(it) && myOthers() ? 6000 : 15000); return; }   // البيانات تصل — امنحه وقتاً إضافياً
    onFail(it, 'timeout');
  };
  pvTimers.start = setTimeout(onTimeout, direct ? 9000 : canHop(it) && myOthers() ? 12000 : 25000);
  if(!pv.played) pvMsg('جاري التشغيل: ' + (it.name||''));
  try{
    if(pv.forceTx){ await playTranscode(it, url); return; }
    if(isHlsUrl(it, att)) { pv.mode='hls'; await playHls(v, url, it); }
    else if(live && (att.ext==='ts' || px(it).type!=='xtream')){ pv.mode='mpegts'; await playTs(v, url+'&live=1', true, it); }
    else if(!live && pv.type==='xtream' && !proxyOf(pv.r) && !pv.r.ua && !pv.noDirect){   // الأفلام: مباشرة من السيرفر (أسرع)
      pv.mode='vod-direct'; v.src = directUrl(it); try{ await v.play(); }catch(e){}
    }
    else { pv.mode='direct'; v.src = url; try{ await v.play(); }catch(e){} }
  }catch(e){ if(pv && pv.cur===it){ if(pv.played) onFail(it, 'lib'); else { pvLoad(false); pvMsg((e.message||'تعذّر التشغيل')+' — جرّب «فتح خارجياً».'); } } }
}
async function playTs(v, url, live, it){
  await ensureMpegts();
  if(!(window.mpegts && mpegts.isSupported())){ v.src = url; try{ await v.play(); }catch(e){} return; }
  if(!pv || pv.cur!==it) return;
  const me = pv.player = mpegts.createPlayer({type:'mpegts', isLive:live, url}, {enableWorker:false, enableStashBuffer:true, stashInitialSize:384, liveBufferLatencyChasing:false,
    autoCleanupSourceBuffer:true, autoCleanupMaxBackwardDuration:40, autoCleanupMinBackwardDuration:20});   // ذاكرة أقل: القنوات عالية الجودة كانت تملأ ذاكرة المشغّل
  me.attachMediaElement(v); me.load();
  me.on(mpegts.Events.ERROR, (type, detail, info) => {
    if(!pv || pv.cur!==it || pv.player!==me) return;
    if(type==='MediaError' && pv.played < 3) onDecodeFail(it, {}, url.replace(/&live=1$/, '')); else onFail(it, pv.played ? 'stall' : 'net:'+(detail||''));
  });
  try{ v.playbackRate = 1.0; await v.play(); }catch(e){}
}
async function playHls(v, url, it){
  await ensureHls();
  if(!pv || pv.cur!==it) return;
  if(window.Hls && Hls.isSupported()){
    const h = pv.hls = new Hls({maxBufferLength:40, maxMaxBufferLength:90, backBufferLength:30, manifestLoadingMaxRetry:3, levelLoadingMaxRetry:12, fragLoadingMaxRetry:6,
      levelLoadingRetryDelay:1000, fragLoadingRetryDelay:800, levelLoadingMaxRetryTimeout:6000, fragLoadingMaxRetryTimeout:5000});
    let net = 0, med = 0;
    h.on(Hls.Events.FRAG_BUFFERED, () => { net = 0; });
    h.on(Hls.Events.ERROR, (ev, d) => {
      if(!d || !d.fatal || !pv || pv.cur!==it || pv.hls!==h) return;
      if(d.type===Hls.ErrorTypes.MEDIA_ERROR){
        if(++med <= 3){ try{ h.recoverMediaError(); v.play().catch(()=>{}); return; }catch(e){} }
        return pv.played >= 3 ? onFail(it, 'hls:'+(d.details||'')) : onDecodeFail(it, {}, url);
      }
      if(pv.played && d.type===Hls.ErrorTypes.NETWORK_ERROR && ++net <= 8){         // تعثّر لحظي في الشبكة: أكمل دون إعادة تشغيل
        pvTimers.hls = setTimeout(() => { if(pv && pv.hls===h){ try{ h.startLoad(); }catch(e){} } }, Math.min(6000, 800*net)); return;
      }
      onFail(it, 'hls:'+(d.details||''));
    });
    h.loadSource(url); h.attachMedia(v);
  } else v.src = url;
  try{ await v.play(); }catch(e){}
}
async function playTranscode(it, url){
  const v = $('#pvVideo'), live = isLiveItem(it);
  if(!pv.played) pvMsg('تحليل البث لاختيار طريقة التحويل...');
  if(!pv.txMode || pv.txFor!==it){
    let mode = 'full';
    try{ const c = await api('/api/codec', {src:url}); if(c.ok){ pv.codec = c; if(c.video==='h264') mode = 'audio'; } }catch(e){}
    if(!pv || pv.cur!==it) return;
    pv.txMode = mode; pv.txFor = it;
    if(live) await new Promise(r => setTimeout(r, 800));    // دع السيرفر يغلق اتصال التحليل أولاً
    if(!pv || pv.cur!==it) return;
  }
  const mode = pv.txMode;
  pv.mode = 'transcode-'+mode; pv.txTried = true;
  if(!live){ pv.base = Math.floor(pv.resumeAt || UI.resume[sk()+'|'+itemKey(it)] || 0); if(pv.base < 10) pv.base = 0; pv.resumeAt = 0; }
  const src = live && !isHlsUrl(it, attemptsOf(it)[Math.min(pv.att, attemptsOf(it).length-1)]) ? url+'&live=1' : url;
  const turl = `/transcode?t=${window.__TOKEN__}&s=${px(it).sid}&mode=${mode}&fmt=${live?'ts':'mp4'}${!live && pv.base ? '&ss='+pv.base : ''}&src=${encodeURIComponent(src)}`;
  if(!pv.played) pvMsg((mode==='audio' ? 'تحويل الصوت فقط (الفيديو كما هو)' : 'تحويل الفيديو والصوت (قد يستهلك المعالج)') + ' عبر ffmpeg...');
  if(live) await playTs(v, turl, true, it); else { v.src = turl; try{ await v.play(); }catch(e){} }
}
async function onDecodeFail(it, att, url){
  if(pv && pv.cur===it && canHop(it) && !pv.txTried && mySwitch('decode')) return;
  if(!pv || pv.cur!==it || pv.txTried) { if(pv && pv.cur===it){ pvLoad(false); pvMsg('الترميز غير مدعوم داخل الأداة — استخدم «فتح خارجياً».'); } return; }
  if(!CAPS.ffmpeg){ pvLoad(false); pvMsg('الترميز غير مدعوم (HEVC/AC3...). ثبّت ffmpeg لتفعيل التحويل اللحظي، أو استخدم «فتح خارجياً».'); return; }
  if(!isLiveItem(it)) pv.resumeAt = $('#pvVideo').currentTime || pv.resumeAt;
  pv.txTried = true; pv.forceTx = true; pvStop(); pvMsg('صيغة غير مدعومة — جاري التحويل عبر ffmpeg...');
  pvTimers.re = pvWait(() => { if(pv && pv.cur===it) startAttempt(it); }, 1200);
}
// انقطع ما كان يعمل: استمر في المحاولة، والفيلم يكمل من الدقيقة نفسها
function recoverPlay(it, why){
  const v = $('#pvVideo'), live = isLiveItem(it), n = attemptsOf(it).length;
  if(pv.recovering) return true;
  if(!pv.badAt) pv.badAt = Date.now();
  if(Date.now()-pv.badAt > (live ? 20 : 6)*60000) return false;
  pv.recovering = true; pv.tries++; pv.runOk = 0;
  if(!live){ const t = (pv.base||0) + (v.currentTime||0); if(t > 1 && (v.currentTime||0) > 0.5) pv.resumeAt = t; else if(pv.base) pv.resumeAt = pv.base; pv.noDirect = true; }
  else if(n > 1 && !pv.forceTx && pv.tries % 3 === 0) pv.att = (pv.att+1) % n;            // جرّب الصيغة الأخرى بين الحين والآخر
  const w = [600,1500,2500,4000,6000,9000,15000,20000][Math.min(pv.tries-1, 7)];
  try{ api('/api/log', {op:'add', msg:`انقطاع [${live?'بث':'فيلم'}] «${it.name||''}» — ${why}، الوضع: ${pv.mode}، محاولة ${pv.tries}`}); }catch(e){}
  pvStop();
  pvMsg(live ? `انقطع البث من السيرفر — إعادة الاتصال تلقائياً (محاولة ${pv.tries})...` : `انقطع الفيلم — استكمال من نفس الدقيقة (محاولة ${pv.tries})...`);
  pvTimers.re = pvWait(() => { if(pv && pv.cur===it) startAttempt(it); }, w);
  return true;
}
async function onFail(it, why){
  if(!pv || pv.cur!==it) return;
  clearTimeout(pvTimers.start);
  if(canHop(it) && mySwitch(why)) return;
  const live = isLiveItem(it), atts = attemptsOf(it);
  if(pv.played >= 3 && recoverPlay(it, why)) return;
  const again = (ms) => { pvStop(); pvTimers.re = pvWait(() => { if(pv && pv.cur===it) startAttempt(it); }, ms); };
  if(pv.mode==='vod-direct' && !pv.started){ pv.noDirect = true; pvMsg('جاري التشغيل عبر الوسيط المحلي...'); return again(300); }
  if(!pv.started && pv.att+1 < atts.length){ pv.att++; pvMsg('جاري تجربة صيغة بديلة...'); return again(1200); }   // انتظر تحرير الاتصال ثم جرّب الصيغة التالية
  if(live && pv.tries < 3 && (pv.started || why==='stall' || why==='ended')){          // إعادة اتصال تلقائية
    pv.tries++; const w = [1500,3000,6000][pv.tries-1]; pvStop(); pvMsg(`انقطع البث — إعادة الاتصال (${pv.tries}/3)...`);
    pvTimers.re = pvWait(() => { if(pv && pv.cur===it){ pv.att = 0; startAttempt(it); } }, w); return;
  }
  pvStop(); keepAwake(false);
  await new Promise(res => setTimeout(res, 1200));          // لا تفحص قبل أن يغلق السيرفر الاتصال السابق
  if(!pv || pv.cur!==it) return;
  if(!live && pv.type==='xtream' && !it._resolved){          // فيلم/حلقة: ابحث عن الامتداد الحقيقي للملف
    it._resolved = true; pvLoad(true);
    pvMsg('السيرفر رفض الملف — جاري البحث عن الصيغة الصحيحة للملف...');
    try{
      const rr = await api('/api/vod_resolve', {host:hostOf(pv.r), username:pv.r.username, password:pv.r.password, vod_id:it.id, ext:it.ext||'', kind:kindOf(it), proxy:proxyOf(pv.r), ua:pv.r.ua||''});
      if(!pv || pv.cur!==it) return;
      try{ api('/api/log', {op:'add', msg:`بحث الامتداد لـ «${it.name}»: ` + (rr.tried||[]).map(t => t.ext+'='+t.status).join('، ')}); }catch(e){}
      if(rr.ext && rr.ext !== (it.ext||'')){
        it.ext = rr.ext; pv.att = 0; pv.started = false; pv.noDirect = false; pv.txTried = false; pv.forceTx = false;
        pvMsg('وُجدت الصيغة الصحيحة (' + rr.ext + ') — جاري التشغيل...'); return startAttempt(it);
      }
      if(!rr.ext){ pvLoad(false); pvMsg('السيرفر يرفض هذا الملف بكل الصيغ (' + (rr.tried||[]).map(t => t.ext+': '+t.status).slice(0,4).join('، ') + ') — الملف معطّل على السيرفر أو غير مسموح لحسابك.'); return; }
    }catch(e){}
  }
  pvLoad(false);
  const url = surl(it, atts[0].ext); let d = null;
  try{ const r = await fetch(url+'&probe=1'); d = await r.json(); }catch(e){}
  if(!pv || pv.cur!==it) return;
  pvMsg(diagMsg(d) + ' جرّب «فتح خارجياً» أو زر «تحويل».');
  try{ api('/api/log', {op:'add', msg:`فشل التشغيل [${kindOf(it)}] «${it.name}» — السبب: ${why}، الوضع: ${pv.mode}، الفحص: ${d ? (d.status||'')+' '+(d.kind||'')+' '+(d.msg||'') : 'لا رد'}`}); }catch(e){}
}
function diagMsg(d){
  if(!d) return 'تعذّر الوصول إلى السيرفر.';
  const st = d.status;
  if(d.kind==='html') return 'السيرفر أعاد صفحة ويب بدل البث — غالباً الحساب محظور أو منتهٍ.';
  if(st===401 || st===403 || st===455) return 'رفض السيرفر البث (رمز '+st+') — الحساب محظور أو عدد الاتصالات ممتلئ.';
  if(st===404 || st===512 || st===400) return 'هذا المحتوى غير متوفر على السيرفر حالياً (رمز '+st+').';
  if(!st) return (d.msg || 'تعذّر الوصول إلى السيرفر') + ' — جرّب تفعيل بروكسي.';
  if(st===200 && d.bytes===0) return 'السيرفر فتح الاتصال لكن لم يرسل بيانات.';
  return 'تعذّر بدء البث (رمز '+st+').';
}
function resumeTo(it){
  const p = UI.resume[sk()+'|'+itemKey(it)], v = $('#pvVideo');
  if(p && p>10 && v.duration && p < v.duration-30){ try{ v.currentTime = p; toast('استئناف من '+Math.floor(p/60)+':'+String(Math.floor(p%60)).padStart(2,'0')); }catch(e){} }
}
let lastResSave = 0;
function saveResume(it){
  const v = $('#pvVideo'), now = Date.now(); if(now-lastResSave < 5000 || !v.duration) return; lastResSave = now;
  const k = sk()+'|'+itemKey(it), t = (pv.forceTx ? pv.base||0 : 0) + v.currentTime;
  if(!pv.forceTx && v.currentTime > v.duration-30) delete UI.resume[k]; else UI.resume[k] = Math.floor(t);
  saveSoon();
}
// ---------------- لصق / نسخ في النافذة المستقلة (ماك) ----------------
async function clipRead(){
  if(NATIVE() && window.pywebview.api.clipboard_get){ try{ return await window.pywebview.api.clipboard_get(); }catch(e){} }
  try{ return await navigator.clipboard.readText(); }catch(e){ return null; }
}
async function clipWrite(t){
  if(NATIVE() && window.pywebview.api.clipboard_set){ try{ await window.pywebview.api.clipboard_set(t); return true; }catch(e){} }
  try{ await navigator.clipboard.writeText(t); return true; }catch(e){ return false; }
}
function insertText(el, t){
  if(!el || t == null) return;
  el.focus();
  const a = el.selectionStart ?? el.value.length, b = el.selectionEnd ?? el.value.length;
  el.value = el.value.slice(0, a) + t + el.value.slice(b);
  el.selectionStart = el.selectionEnd = a + t.length;
  el.dispatchEvent(new Event('input', {bubbles:true}));
}
const isField = el => el && (el.tagName==='TEXTAREA' || (el.tagName==='INPUT' && /^(text|search|number|)$/i.test(el.type||'')));
async function doPaste(el){
  const t = await clipRead();
  if(t == null) return toast('تعذّر الوصول للحافظة — استخدم ⌘V');
  if(!t) return toast('الحافظة فارغة');
  insertText(el, t);
}
$('#btnPaste').onclick = () => doPaste($('#inp'));
// اختصارات ⌘V/⌘C/⌘X/⌘A تعمل مع لوحة المفاتيح العربية أيضاً (حسب موضع الزر لا الحرف)
document.addEventListener('keydown', async e => {
  if(!NATIVE() || !(e.metaKey || e.ctrlKey) || !isField(document.activeElement)) return;
  const el = document.activeElement, sel = el.value.slice(el.selectionStart||0, el.selectionEnd||0);
  if(e.code==='KeyV'){ e.preventDefault(); doPaste(el); }
  else if(e.code==='KeyC' && sel){ e.preventDefault(); clipWrite(sel); }
  else if(e.code==='KeyX' && sel){ e.preventDefault(); clipWrite(sel); insertText(el, ''); }
  else if(e.code==='KeyA'){ e.preventDefault(); el.select(); }
}, true);
// قائمة الزر الأيمن داخل خانات الكتابة (النافذة المستقلة تخفي قائمة النظام)
document.addEventListener('contextmenu', e => {
  const el = e.target;
  if(!isField(el) || !NATIVE()) return;
  e.preventDefault();
  const m = $('#ctxm'), sel = el.value.slice(el.selectionStart||0, el.selectionEnd||0);
  m.innerHTML = `<button class="sec" data-c="paste" style="width:100%;margin:2px 0">📋 لصق</button>` +
    (sel ? `<button class="sec" data-c="copy" style="width:100%;margin:2px 0">📄 نسخ</button><button class="sec" data-c="cut" style="width:100%;margin:2px 0">✂️ قص</button>` : '') +
    `<button class="sec" data-c="all" style="width:100%;margin:2px 0">🔲 تحديد الكل</button>`;
  m.style.left = Math.min(e.clientX, window.innerWidth - 170) + 'px'; m.style.top = Math.min(e.clientY, window.innerHeight - 160) + 'px';
  m.classList.add('on');
  m.onclick = ev => {
    const c = ev.target.closest('[data-c]'); if(!c) return; m.classList.remove('on');
    if(c.dataset.c==='paste') doPaste(el);
    else if(c.dataset.c==='copy') clipWrite(sel);
    else if(c.dataset.c==='cut'){ clipWrite(sel); insertText(el, ''); }
    else { el.focus(); el.select(); }
  };
});
document.addEventListener('click', e => { if(!e.target.closest('#ctxm')) $('#ctxm').classList.remove('on'); });

// ---------------- إظهار / إخفاء المجموعات ----------------
let grpKind = 'live', grpState = null;
async function openGroups(kind){
  if(!pv || !pv.data) return toast('انتظر حتى تُحمَّل القوائم');
  grpKind = (kind==='vod' || kind==='series') && pv.type==='xtream' ? kind : 'live';
  [...$('#grpTabs').children].forEach(b => { b.classList.toggle('sel', b.dataset.k===grpKind); b.style.display = (b.dataset.k==='live' || pv.type==='xtream') ? '' : 'none'; });
  $('#grpm').classList.add('on'); $('#grpList').innerHTML = '<div class="small">⏳ جاري التحميل...</div>';
  if(grpKind !== 'live') await ensureLoaded(grpKind);
  if(!pv) return;
  const d = pv.data[grpKind] || {cats:{}, items:[]}, cnt = {};
  (d.items||[]).forEach(c => { const k = String(c.cat); cnt[k] = (cnt[k]||0) + 1; });
  const hs = hidSet(grpKind);
  grpState = Object.entries(d.cats||{}).map(([id,n]) => ({id:String(id), name:n||id, n:cnt[String(id)]||0, on:!hs.has(String(id))}));
  $('#grpQ').value = ''; drawGroups();
}
function drawGroups(){
  const q = jnorm($('#grpQ').value);
  const list = (grpState||[]).map((g,i) => [g,i]).filter(([g]) => !q || jnorm(g.name).includes(q));
  const hidden = (grpState||[]).filter(g => !g.on).length;
  $('#grpInfo').textContent = `${(grpState||[]).length} مجموعة — المخفية: ${hidden}`;
  $('#grpList').innerHTML = list.map(([g,i]) => `<label class="it" style="cursor:pointer"><input type="checkbox" data-i="${i}" ${g.on?'checked':''}><span title="${esc(g.name)}">${esc(g.name)}</span><em>${g.n}</em></label>`).join('') || '<div class="small">لا توجد مجموعات</div>';
}
$('#pvGroups').onclick = () => openGroups(pv && pv.tab);
$('#grpTabs').onclick = e => { const t = e.target.closest('.tab'); if(t) openGroups(t.dataset.k); };
$('#grpQ').oninput = drawGroups;
$('#grpList').onchange = e => { const c = e.target.closest('[data-i]'); if(c){ grpState[+c.dataset.i].on = c.checked; drawGroups(); } };
$('#grpAll').onclick = () => { const q = jnorm($('#grpQ').value); (grpState||[]).forEach(g => { if(!q || jnorm(g.name).includes(q)) g.on = true; }); drawGroups(); };
$('#grpNone').onclick = () => { const q = jnorm($('#grpQ').value); (grpState||[]).forEach(g => { if(!q || jnorm(g.name).includes(q)) g.on = false; }); drawGroups(); };
$('#grpClose').onclick = () => closeOv('#grpm');
$('#grpSave').onclick = () => {
  if(!pv || !grpState) return;
  const h = hiddenOf(pv.r); h[grpKind] = grpState.filter(g => !g.on).map(g => g.id);
  closeOv('#grpm'); saveNow();
  if(pv.tab===grpKind || pv.tab==='all'){ fillCats(); buildList(); }
  toast(`تم الحفظ — ${h[grpKind].length} مجموعة مخفية`);
};

// ---- إحصاءات حية ----
function statsTick(){
  if(!pv) return; const v = $('#pvVideo'), L = [];
  L.push('الوضع: ' + (pv.mode||'—'));
  if(v.videoWidth) L.push(`الدقة: ${v.videoWidth}×${v.videoHeight}`);
  if(pv.codec) L.push(`الترميز: ${pv.codec.video||'?'} / ${pv.codec.audio||'?'}`);
  try{ if(v.buffered.length) L.push('المخزّن: '+(v.buffered.end(v.buffered.length-1)-v.currentTime).toFixed(1)+' ث'); }catch(e){}
  const s = pv.player && pv.player.statisticsInfo; if(s){ L.push('السرعة: '+Math.round(s.speed||0)+' KB/s'); }
  if(pv.hls){ L.push('نطاق: '+Math.round((pv.hls.bandwidthEstimate||0)/1000)+' kbps'); }
  try{ const q = v.getVideoPlaybackQuality(); L.push(`الإطارات: ${q.totalVideoFrames} (مُسقَط ${q.droppedVideoFrames})`); }catch(e){}
  $('#pvStats').textContent = L.join('\n');
}
$('#pvSt').onclick = () => { const e = $('#pvStats'); e.classList.toggle('on'); clearInterval(statsTick.t); if(e.classList.contains('on')){ statsTick(); statsTick.t = setInterval(statsTick, 1000); } };

$('#pvTabs').onclick = e => { const t = e.target.closest('.tab'); if(t && pv) switchTab(t.dataset.k); };
$('#pvBack').onclick = () => { pv.view='list'; pv.curSeries=null; $('#pvBack').style.display='none'; fillCats(); $('#pvQ').value = (pv.tab==='all'||pv.tab==='res') ? (pv.allQ||'') : ''; $('#pvInfo').innerHTML=''; buildList(); pvMsg(pv.tab==='all' ? 'نتائج البحث الشامل.' : 'اختر مسلسلاً.'); };
$('#pvClose').onclick = pvClose;
$('#ov').onclick = e => { if(e.target===$('#ov')) pvClose(); };
$('#pvQ').oninput = () => { if(pv){ $('#pvChs').scrollTop = 0; buildList(); } };
$('#pvCat').onchange = () => { if(pv){ if(pv.myMode){ UI.myCat = $('#pvCat').value; saveSoon(); } $('#pvChs').scrollTop = 0; buildList(); } };
$('#pvChs').onclick = e => { const d = e.target.closest('.ch'); if(d && d.dataset.i!=null && pv) onItemClick(+d.dataset.i, e); };
$('#pvFav').onclick = toggleFav;
$('#pvTx').onclick = () => { if(!(pv && pv.cur)) return toast('اختر عنصراً أولاً'); pvStop(); pv.forceTx = !pv.forceTx; startAttempt(pv.cur); toast(pv.forceTx ? 'تحويل ffmpeg مفعّل' : 'تم إيقاف التحويل'); };
async function toggleFs(){
  const w = $('#pvWrap');
  if(document.body.classList.contains('nfs')){                 // الخروج من ملء الشاشة البديل
    document.body.classList.remove('nfs'); if(NATIVE()) window.pywebview.api.fullscreen(); return;
  }
  if(document.fullscreenElement || document.webkitFullscreenElement){ (document.exitFullscreen || document.webkitExitFullscreen).call(document); return; }
  try{
    const req = w.requestFullscreen || w.webkitRequestFullscreen; if(!req) throw new Error('no fs');
    await req.call(w);
  }catch(e){                                                     // النافذة المستقلة: ملء شاشة للنافذة كلها + الفيديو يغطيها
    document.body.classList.add('nfs'); if(NATIVE()) window.pywebview.api.fullscreen();
  }
}
$('#pvFs').onclick = toggleFs;
$('#pvFs2').onclick = e => { e.stopPropagation(); toggleFs(); };
$('#pvWrap').addEventListener('dblclick', e => { e.preventDefault(); e.stopPropagation(); toggleFs(); });
document.addEventListener('click', e => {
  const a = e.target.closest && e.target.closest('a[target=_blank]');
  if(a && NATIVE()){ e.preventDefault(); window.pywebview.api.open_url(a.href); }
});
$('#pvPip').onclick = async () => { try{ const v=$('#pvVideo'); document.pictureInPictureElement ? await document.exitPictureInPicture() : await v.requestPictureInPicture(); }catch(e){ toast('صورة داخل صورة غير متاحة الآن'); } };
$('#pvVideo').addEventListener('volumechange', () => { if(pv){ UI.vol = $('#pvVideo').volume; saveSoon(); } });
$('#pvRefresh').onclick = async () => {
  if(pv && pv.myMode) return mySync(UI.my||[], true);
  if(!pv) return; pvMsg('جاري إعادة جلب القوائم من السيرفر...'); delete PVC[sk()];
  pv.forceLists = true;
  let err=''; try{ err = await loadContent(true); }catch(e){ err='تعذر الجلب'; }
  if(!pv) return; tabLabels(); await switchTab(pv.tab==='fav'||pv.tab==='recent' ? pv.tab : pv.tab);
  pvMsg(err ? ('تعذر الجلب: '+err) : 'تم تحديث القوائم.');
};
$('#pvSrv').onchange = () => {
  const r = rows.find(x => x.id === +$('#pvSrv').value); if(!r || !pv) return;
  const catName = $('#pvCat').selectedOptions[0] && $('#pvCat').value ? $('#pvCat').selectedOptions[0].textContent : '';
  openPlayer(r, {q:$('#pvQ').value, catName});
};
$('#pvCopy').onclick = async () => { const u = pv && pv.cur ? directUrl(pv.cur) : ''; if(u){ await copyText(u); toast('تم نسخ الرابط'); } else toast(pv&&pv.cur ? 'لا يوجد رابط مباشر لهذا النوع' : 'اختر عنصراً أولاً'); };
$('#pvExt').onclick = async () => {
  if(!(pv && pv.cur)) return toast('اختر عنصراً أولاً');
  const it = pv.cur, atts = attemptsOf(it);
  pvMsg('جاري الفتح في مشغّل خارجي...');
  const useProxy = proxyOf(px(it).r) || ($('#proxy').value||'').trim();
  try{
    const res = await api('/api/open', {path:surl(it, atts[0].ext) + (isLiveItem(it) && !isHlsUrl(it, atts[0]) ? '&live=1' : ''), direct: useProxy ? '' : directUrl(it)});
    if(res.ok){ toast('يُفتح الآن في ' + (res.via||'المشغّل')); pvMsg('تم الإرسال إلى المشغّل الخارجي.'); }
    else { toast('لم يُعثر على مشغّل'); pvMsg((res.reason||'تعذّر العثور على مشغّل خارجي')+' — ثبّت VLC أو mpv أو حدّد مساراً في الإعدادات.'); }
  }catch(e){ toast('تعذّر الفتح الخارجي'); }
};
function pvStep(d){
  if(!pv || !pv.list.length) return;
  let i = (pv.cur ? pv.list.findIndex(e => e.it && sameItem(e.it, pv.cur)) : -1) + d;
  while(i>=0 && i<pv.list.length && pv.list[i].h) i += d;
  if(i<0 || i>=pv.list.length) return;
  const box = $('#pvChs'); box.scrollTop = Math.max(0, i*RH - box.clientHeight/2);
  onItemClick(i);
}


// ---------------- البحث في قنوات السيرفرات ----------------
const chTerms = () => $('#chq').value.split(/[,،;\n]+/).map(x => x.trim()).filter(x => x.length>=2);
function renderChSaved(){
  $('#chSaved').innerHTML = (UI.chTerms||[]).map((t,i) => `<span class="chchip" data-i="${i}" title="بحث بهذه الكلمات">${esc(t)}<i data-x="${i}" title="حذف">✕</i></span>`).join('');
}
$('#chSaved').onclick = e => {
  const x = e.target.closest('[data-x]'); if(x){ UI.chTerms.splice(+x.dataset.x,1); renderChSaved(); saveSoon(); return; }
  const c = e.target.closest('.chchip'); if(c){ $('#chq').value = UI.chTerms[+c.dataset.i]; $('#btnChSearch').click(); }
};
$('#chq').addEventListener('keydown', e => { if(e.key==='Enter'){ e.preventDefault(); $('#btnChSearch').click(); } });
$('#chq').addEventListener('input', () => { UI.chq = $('#chq').value; saveSoon(); });
$('#btnChClear').onclick = () => { rows.forEach(r => delete r.chs); if(filter==='chmatch') filter='all'; if(UI.colf) delete UI.colf.chs; render(); };
$('#btnChSearch').onclick = async () => {
  if(running) return toast('انتظر حتى ينتهي الفحص الحالي');
  const terms = chTerms();
  if(!terms.length) return toast('اكتب اسم القناة (حرفان على الأقل)');
  let list = rows.filter(r => grp(r.state)==='ok');
  if(selected().length) list = selected();
  if(!list.length) return toast('لا توجد سيرفرات شغّالة — افحص السيرفرات أولاً');
  const label = terms.join(', ');
  UI.chTerms = [label].concat((UI.chTerms||[]).filter(t => t!==label)).slice(0,10); renderChSaved();
  const verify = $('#chVerify').checked, force = !!$('#btnChSearch')._force;
  const kinds = [['live','#chkLive'],['vod','#chkVod'],['series','#chkSeries']].filter(([k,id]) => $(id).checked).map(([k]) => k);
  if(!kinds.length) return toast('اختر نوعاً واحداً على الأقل: قنوات أو أفلام أو مسلسلات');
  UI.chKinds = kinds;
  rows.forEach(r => { if(!list.includes(r)) delete r.chs; });
  list.forEach(r => r.chs = {busy:true, terms});
  running = true; stop = false; setBtns(); render();
  const conc = Math.max(1, Math.min(20, +$('#conc').value || 8));
  let i = 0, done = 0, found = 0; const total = list.length;
  $('#bar').style.width = '0%';
  msg(`جاري البحث عن «${label}» في محتوى ${total} سيرفر...`);
  async function w(){
    while(!stop && i < list.length){
      const r = list[i++];
      try{
        const out = await api('/api/chsearch', checkPayload(r, {terms, verify, force, kinds, timeout: Math.max(20, +$('#tmo').value || 15)}));
        r.chs = Object.assign(out, {terms, at: Date.now()});
        if(out.count>0) found++;
      }catch(e){ if(stop){ delete r.chs; touch(r); break; } r.chs = {error:'تعذّر الاتصال بالأداة', terms}; }
      done++; $('#bar').style.width = (done/total*100).toFixed(1)+'%';
      msg(`البحث في المحتوى: ${done}/${total} — وُجدت في ${found} سيرفر`);
      touch(r);
    }
  }
  await Promise.all(Array.from({length:Math.min(conc,total)}, w));
  list.forEach(r => { if(r.chs && r.chs.busy) delete r.chs; });
  running = false; setBtns();
  msg(stop ? `تم الإيقاف — وُجدت «${label}» في ${found} سيرفر.` : `انتهى البحث: «${label}» موجودة في ${found} من ${total} سيرفر.`);
  render();
};
let chmRow = null;
function openChMatches(r){
  chmRow = r; const x = r.chs || {};
  $('#chmHost').textContent = (r.title || defaultName(r.host)) + (r.username ? ' — ' + r.username : '');
  const v = x.verified;
  const by = x.by || {}, parts = [['live','📺 قنوات'],['vod','🎬 أفلام'],['series','📂 مسلسلات']].filter(([k]) => by[k]).map(([k,l]) => `${l}: ${by[k]}`).join(' — ');
  $('#chmInfo').innerHTML = `البحث: <b>${esc((x.terms||[]).join(', '))}</b> — ${x.count} نتيجة من أصل ${x.total}${parts ? '<br>'+parts : ''}` +
    (v ? `<br>${v.ok ? '✅ تم التأكد أن «'+esc(v.name)+'» تبث'+(v.kbps?` (${v.kbps} kbps)`:'') : '⚠️ لم تبث القنوات المجرَّبة: '+esc(v.why||'')}` : '') +
    (x.count > (x.matches||[]).length ? `<br><span class="small">يُعرض أول ${(x.matches||[]).length} نتيجة.</span>` : '');
  $('#chmQ').value = ''; drawChm(); $('#chm').classList.add('on');
}
function drawChm(){
  const q = $('#chmQ').value.trim().toLowerCase(), m = ((chmRow && chmRow.chs && chmRow.chs.matches) || []);
  $('#chmList').innerHTML = m.map((x,i) => [x,i]).filter(([x]) => !q || (x.name+' '+(x.cat||'')).toLowerCase().includes(q))
    .map(([x,i]) => `<div class="it"><button class="icon" data-i="${i}" title="${x.kind==='series'?'فتح الحلقات':'تشغيل'}">${x.kind==='series'?'📂':'▶️'}</button><span title="${esc(x.name)}">${({live:'📺 ',vod:'🎬 ',series:'📂 '})[x.kind||'live']}${esc(x.name)}</span><em>${esc(x.cat||'')}</em></div>`).join('') || '<div class="small">لا يوجد</div>';
}
$('#chmQ').oninput = drawChm;
$('#chmClose').onclick = () => closeOv('#chm');
$('#chmList').onclick = async e => {
  const b = e.target.closest('[data-i]'); if(!b || !chmRow) return;
  const all = chmRow.chs.matches || [], m = all[+b.dataset.i]; closeOv('#chm');
  await openPlayer(chmRow, {results: all, q: ''});      // كل نتائج البحث تُحمَّل في المشغّل معاً
  if(!pv) return;
  const same = it => (it.kind||'live')===(m.kind||'live') && ((m.cmd && it.cmd===m.cmd) || (m.ou && it.ou===m.ou) || (!m.cmd && !m.ou && String(it.id)===String(m.id)));
  const idx = pv.list.findIndex(e => e.it && same(e.it));
  if(idx >= 0){ const box = $('#pvChs'); box.scrollTop = Math.max(0, idx*RH - box.clientHeight/2); onItemClick(idx); }
  toast((pv.results||[]).length + ' نتيجة في تبويب «📋 النتائج» — اختر أي واحدة للتبديل');
};


// ---------------- تخطيط ديناميكي حسب حجم النافذة ----------------
function fitTable(){
  const tw = $('.tw'); if(!tw) return;
  const top = tw.getBoundingClientRect().top + window.scrollY;
  const h = window.innerHeight - Math.min(top, window.innerHeight*0.45) - 28;
  tw.style.maxHeight = Math.max(300, h) + 'px';
}
let fitT = 0;
window.addEventListener('resize', () => { clearTimeout(fitT); fitT = setTimeout(() => { renderHead(); fitTable(); }, 120); });
$('#btnCompact').onclick = () => {
  document.body.classList.toggle('compact');
  UI.compact = document.body.classList.contains('compact');
  $('#btnCompact').textContent = UI.compact ? '⬍ إظهار خانة الإدخال' : '⬍ تكبير الجدول';
  renderHead(); fitTable(); saveSoon();
};


// ---------------- هوية المشغّل (User-Agent) لكل سيرفر ----------------
let uaRows = [];
function uaName(ua){
  if(!ua) return 'تلقائي';
  const o = [...$('#uaSel').options].find(o => o.value===ua);
  return o ? o.textContent : ua.slice(0, 24);
}
function openUa(list){
  uaRows = list; if(!list.length) return;
  const cur = list[0].ua || '';
  const known = [...$('#uaSel').options].some(o => o.value===cur);
  $('#uaSel').value = known ? cur : '__custom'; $('#uaCustom').value = known ? '' : cur;
  $('#uaCustomRow').style.display = $('#uaSel').value==='__custom' ? '' : 'none';
  $('#uaRes').innerHTML = ''; $('#uaDetMsg').textContent = '';
  $('#uamFor').textContent = list.length > 1 ? `(${list.length} سيرفرات محددة)` : (list[0].title || defaultName(list[0].host));
  $('#uam').classList.add('on');
}
$('#uaSel').onchange = () => { $('#uaCustomRow').style.display = $('#uaSel').value==='__custom' ? '' : 'none'; if($('#uaSel').value==='__custom') $('#uaCustom').focus(); };
$('#uamClose').onclick = () => closeOv('#uam');
$('#uaSave').onclick = () => {
  let ua = $('#uaSel').value; if(ua==='__custom') ua = $('#uaCustom').value.trim();
  uaRows.forEach(r => { if(ua) r.ua = ua; else delete r.ua; delete r.chs; });
  Object.keys(PVC).forEach(k => delete PVC[k]);
  closeOv('#uam'); render(); toast('تم حفظ هوية المشغّل: ' + uaName(ua));
  if($('#uaRecheck').checked) runChecks(uaRows.slice());
};
$('#bkUa').onclick = () => openUa(selected());
// إزالة علامة 🔞 يدوياً (تبقى محفوظة ولا تعود مع إعادة الفحص)
function unAdult(list, noConfirm){
  list = list.filter(r => r.adult && r.adult.adult);
  if(!list.length) return toast('لا توجد علامة 🔞 على السيرفرات المحددة');
  if(!noConfirm && !confirm(list.length > 1 ? `إزالة علامة 🔞 من ${list.length} سيرفرات؟` : 'إزالة علامة 🔞 من هذا السيرفر؟\n(لن تعود عند إعادة الفحص — يمكن إعادتها من نافذة التفاصيل)')) return;
  list.forEach(r => { r.adult = {adult:false, hits:[], manual:true}; });
  render(); toast(`تمت إزالة العلامة من ${list.length} سيرفر`);
}
$('#bkUnAdult').onclick = () => unAdult(selected());
function addAdult(list){
  list.forEach(r => { r.adult = {adult:true, hits:['أُضيفت يدوياً'], manual:true}; });
  render(); toast(`أُضيفت علامة 🔞 إلى ${list.length} سيرفر`);
}
$('#bkAddAdult').onclick = () => addAdult(selected());
// يلغي القرار اليدوي ويترك الفحص التلقائي يقرر من جديد
async function autoAdult(list){
  if(!list.length) return toast('حدّد سيرفرات أولاً');
  if(running) return toast('انتظر حتى ينتهي الفحص الجاري');
  const ok = list.filter(r => grp(r.state)==='ok'), skip = list.length - ok.length;
  list.forEach(r => { delete r.adult; });
  render();
  if(!ok.length){ toast('أُلغيت العلامة اليدوية — السيرفرات غير العاملة تُفحص عند إعادة فحصها'); return; }
  running = true; stop = false; setBtns();
  const tmo = Math.max(15, +$('#tmo').value || 15), conc = Math.max(1, Math.min(10, +$('#conc').value || 6));
  let i = 0, done = 0, flagged = 0; $('#bar').style.width = '0%';
  async function w(){
    while(!stop && i < ok.length){
      const r = ok[i++]; r.adultBusy = true; touch(r);
      await adultOne(r, tmo);
      r.adultBusy = false; done++; if(r.adult && r.adult.adult) flagged++;
      $('#bar').style.width = (done/ok.length*100).toFixed(1)+'%';
      msg(`فحص محتوى الكبار: ${done}/${ok.length} — عليها علامة 🔞: ${flagged}`); touch(r);
    }
  }
  await Promise.all(Array.from({length:Math.min(conc, ok.length)}, w));
  ok.forEach(r => { r.adultBusy = false; });
  running = false; setBtns(); render();
  msg((stop ? 'أُوقف فحص محتوى الكبار — ' : 'انتهى فحص محتوى الكبار — ') + `عليها علامة 🔞: ${flagged} من ${done}` + (skip ? ` (و${skip} غير عاملة أُلغيت علامتها اليدوية فقط)` : ''));
}
$('#bkAutoAdult').onclick = () => autoAdult(selected());
// علامة 🛡️ VPN للتذكير فقط — لا تغيّر طريقة الاتصال
function setVpnMark(list, on){
  if(!list.length) return;
  if(!on && list.length===1 && !confirm('إزالة علامة 🛡️ VPN من هذا السيرفر؟\n(علامة تذكير فقط — لا تغيّر طريقة الاتصال)')) return;
  list.forEach(r => { r.vpnMark = on; });
  render(); toast(on ? `أُضيفت علامة 🛡️ إلى ${list.length} سيرفر` : `أُزيلت علامة 🛡️ من ${list.length} سيرفر`);
}
// تأكيد يدوي أن البث يعمل — نتيجة الفحص تبقى محفوظة تحته وتعود عند الإلغاء
function setQOk(list, on){
  if(!list.length) return;
  list.forEach(r => { if(on) r.qOk = true; else delete r.qOk; });
  render(); toast(on ? `تم تأكيد أن ${list.length} سيرفر يعمل` : `أُلغي التأكيد عن ${list.length} سيرفر`);
}
$('#bkOk').onclick = () => { const l = selected().filter(r => (r.type||'xtream')==='xtream'); if(!l.length) return toast('هذه العلامة لسيرفرات Xtream فقط'); setQOk(l, !l.every(r => r.qOk)); };
$('#bkVpnOn').onclick = () => setVpnMark(selected(), true);
$('#bkVpnOff').onclick = () => setVpnMark(selected(), false);
async function detectUa(r, stream){
  return api('/api/ua_detect', checkPayload(r, {stream: stream!==false, timeout: 10}));
}
$('#uaDetect').onclick = async () => {
  if(!uaRows.length) return;
  $('#uaDetect').disabled = true;
  if(uaRows.length > 1){                                   // عدة سيرفرات: اكتشف لكل واحد وطبّق الأفضل
    let done = 0, set = 0;
    for(const r of uaRows){
      $('#uaDetMsg').textContent = `جاري الاكتشاف ${++done}/${uaRows.length}...`;
      try{ const d = await detectUa(r, false); if(d.best && !d.default_ok){ r.ua = d.best; set++; } }catch(e){}
    }
    $('#uaDetMsg').textContent = `تم: ضُبطت هوية مخصصة لـ ${set} سيرفر، والباقي يعمل بالتلقائي أو لم تنجح معه أي هوية.`;
    $('#uaDetect').disabled = false; render(); return;
  }
  $('#uaDetMsg').textContent = 'جاري تجربة كل الهويات (قد يستغرق دقيقة)...';
  let d; try{ d = await detectUa(uaRows[0], true); }catch(e){ $('#uaDetMsg').textContent = 'تعذّر الاكتشاف'; $('#uaDetect').disabled = false; return; }
  const ic = v => v===true ? '✅' : v===false ? '❌' : '—';
  $('#uaRes').innerHTML = `<table class="tbl2"><tr><th>الهوية</th><th>قبول الحساب</th><th>البث</th><th>ملاحظة</th></tr>` +
    d.results.map(x => `<tr${x.ua===d.best?' style="background:#123d24"':''}><td>${esc(x.name)}</td><td>${ic(x.api)}</td><td>${ic(x.stream)}</td><td class="small">${esc(x.why||'')}</td></tr>`).join('') + '</table>';
  if(!d.best) $('#uaDetMsg').textContent = '⚠️ لم تنجح أي هوية — المشكلة غالباً ليست في الهوية (حساب منتهٍ أو محظور أو السيرفر متوقف).';
  else if(d.default_ok) $('#uaDetMsg').textContent = '✅ السيرفر يقبل الهوية الافتراضية — لا حاجة لهوية مخصصة (اتركها «تلقائي»).';
  else { $('#uaDetMsg').textContent = '✅ الأنسب: ' + d.best_name + ' — تم اختيارها، اضغط «حفظ».'; $('#uaSel').value = d.best; $('#uaCustomRow').style.display = 'none'; }
  if(d.default_ok) $('#uaSel').value = '';
  $('#uaDetect').disabled = false;
};

// ---------------- أحداث الجدول ----------------
$('#tb').onclick = async e => {
  const cb = e.target.closest('.rsel');
  if(cb){ const r = rows.find(x => x.id === +cb.closest('tr').dataset.id); if(r){ r.sel = cb.checked; cb.closest('tr').classList.toggle('selrow', cb.checked); renderStats(); } return; }
  const gb = e.target.closest('[data-gact]');
  if(gb){
    const g = gb.closest('tr').dataset.g, grpRows = rows.filter(r => keyHost(r.host)===g);
    if(gb.dataset.gact==='check') return runChecks(grpRows);
    let keep;
    if(gb.dataset.gact==='best'){ keep = grpRows.filter(r => dupInfo[r.id] && dupInfo[r.id].best); if(!keep.length) return toast('لا يوجد حساب مؤكد أنه يعمل في هذه المجموعة — افحصها أولاً، أو حدّد ما تريد إبقاءه'); }
    else { keep = grpRows.filter(r => r.sel); if(!keep.length) return toast('حدّد الحساب الذي تريد إبقاءه في هذه المجموعة'); }
    delRows(grpRows.filter(r => !keep.includes(r)).map(r => r.id));
    return;
  }
  const vb = e.target.closest('[data-act=unvpn]');
  if(vb){ const r = rows.find(x => x.id === +vb.closest('tr').dataset.id); if(r) setVpnMark([r], false); return; }
  const ub = e.target.closest('[data-act=unadult]');
  if(ub){ const r = rows.find(x => x.id === +ub.closest('tr').dataset.id); if(r) unAdult([r]); return; }
  const b = e.target.closest('button'); if(!b) return;
  const id = +b.closest('tr').dataset.id; const r = rows.find(x => x.id===id); if(!r) return;
  const a = b.dataset.act;
  if(a==='play') openPlayer(r);
  else if(a==='info') openDetails(r);
  else if(a==='chs') openChMatches(r);
  else if(a==='copy'){ await copyText(m3uOf(r)); toast('تم نسخ رابط M3U'); }
  else if(a==='re') runChecks([r]);
  else if(a==='del') delRows([id]);
  else if(a==='up' || a==='down'){
    const tr0 = b.closest('tr'), y0 = tr0.getBoundingClientRect().top;
    curRow = id; moveRow(id, a==='up' ? -1 : 1); needRow(id);
    const tr1 = document.querySelector(`#tb tr[data-id="${id}"]`);
    if(tr1){ const dy = tr1.getBoundingClientRect().top - y0; const sc = tr1.closest('.tw'); if(sc && sc.scrollHeight > sc.clientHeight + 2) sc.scrollTop += dy; else window.scrollBy(0, dy); }
  }
};
// رقم الترتيب: يكتب المستخدم الموضع الجديد فيُنقل السيرفر إليه وتُرحَّل الباقية للأسفل
const toLatin = v => String(v).replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[۰-۹]/g, d => '۰۱۲۳۴۵۶۷۸۹'.indexOf(d));
function applyOrder(el){
  const n = parseInt(toLatin(el.value).replace(/[^0-9]/g,''), 10), old = +el.dataset.v;
  if(!n || n===old){ el.value = old; return; }
  const id = +el.dataset.id, ids = groupOf(id);
  moveBlock(ids, n - 1);
  const pos = visible().findIndex(r => r.id===ids[0]) + 1;
  msg(ids.length > 1 ? `تم نقل ${ids.length} سيرفرات محددة لتبدأ من الترتيب ${pos}.` : `تم نقل السيرفر إلى الترتيب ${pos}.`);
}
$('#tb').addEventListener('keydown', e => { const el = e.target.closest('.ordin'); if(el && e.key==='Enter'){ e.preventDefault(); el.blur(); } });
$('#tb').addEventListener('focusout', e => { const el = e.target.closest('.ordin'); if(el) applyOrder(el); });
$('#tb').addEventListener('focusin', e => { const el = e.target.closest('.ordin'); if(el) el.select(); });
$('#hr').onclick = e => { const fb = e.target.closest('.fbtn'); if(fb){ e.stopPropagation(); if(fmCol===fb.dataset.fc && $('#fmenu').classList.contains('on')) closeFMenu(); else openFMenu(fb.dataset.fc, fb); return; } if(e.target.id==='selAll'){ const on = e.target.checked; visible().forEach(r => r.sel = on); render(); } };
$('#tb').addEventListener('change', e => {
  const ts = e.target.closest('.typesel'); if(!ts) return;
  const r = rows.find(x => x.id === +ts.closest('tr').dataset.id); if(!r) return;
  const t = ts.value, old = r.type || 'xtream'; if(t===old) return;
  if(t==='stalker'){ r.portal = r.host; r.mac = (r.mac || (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(r.username)?r.username:'')).toUpperCase(); if(r.mac) r.username = r.mac; }
  if(t==='m3u'){ r.m3uurl = r.host; r.rawM3u = ''; }
  r.type = t; r.state = 'pending'; r.message = 'تم تغيير النوع — أعد الفحص'; r.m3u = ''; r.quality = ''; delete r.qOk; delete r.base; render();
  toast('تم تغيير النوع إلى ' + (TYPES.find(x=>x[0]===t)||[])[1] + ' — اضغط 🔁 لإعادة الفحص');
});
function bakeOrder(){
  const vis = visible(); const ids = new Set(vis.map(r => r.id));
  rows = vis.concat(rows.filter(r => !ids.has(r.id)));
  $('#sort').value = 'orig';
}
// المجموعة التي تتحرك معاً: كل المحدد إن كان السيرفر ضمن تحديد متعدد، وإلا السيرفر وحده
function groupOf(id){
  const sel = selected();
  return (sel.length > 1 && sel.some(r => r.id===id)) ? sel.map(r => r.id) : [id];
}
// ينقل مجموعة سيرفرات لتصبح متتالية (بترتيبها الحالي) بدءاً من الموضع target بين باقي السيرفرات الظاهرة
function moveBlock(ids, target){
  bakeOrder();
  const set = new Set(ids), vis = visible();
  const block = vis.filter(r => set.has(r.id)), rest = vis.filter(r => !set.has(r.id));
  if(!block.length) return;
  target = Math.max(0, Math.min(rest.length, target));
  rows = rows.filter(r => !set.has(r.id));
  const anchor = rest[target];
  const at = anchor ? rows.indexOf(anchor) : rows.length;
  rows.splice(at, 0, ...block);
  render(); saveNow();
  flashRows(block.map(r => r.id));
}
function flashRows(ids){
  if(ids.length) needRow(ids[0]);
  const trs = ids.map(id => $('#tb').querySelector(`tr[data-id="${id}"]`)).filter(Boolean);
  if(!trs.length) return;
  trs[0].scrollIntoView({block:'nearest'});
  trs.forEach(tr => tr.classList.add('hi'));
  setTimeout(() => trs.forEach(tr => tr.classList.remove('hi')), 1400);
}
function moveRow(id, dir){
  const ids = groupOf(id), set = new Set(ids), vis = visible();
  const first = vis.findIndex(r => set.has(r.id)); if(first<0) return;
  const before = vis.slice(0, first).filter(r => !set.has(r.id)).length;   // موضع المجموعة بين الباقي
  const compact = vis.filter(r => set.has(r.id)).every((r,k,a) => k===0 || vis.indexOf(r)===vis.indexOf(a[k-1])+1);
  moveBlock(ids, compact ? before + dir : before);                          // أول ضغطة تجمعها متتالية
}
$('#btnReverse').onclick = () => { if(!rows.length) return toast('لا توجد سيرفرات'); bakeOrder(); rows.reverse(); render(); saveNow(); msg('تم عكس الترتيب.'); };
function bestOf(list){
  const sv = r => r.unlimited ? 1e12 : (r.days_left!=null ? r.days_left : -1e12);
  const RK = {ok:0, pending:1, offline:2, expired:3, bad:4}, og = r => RK[grp(r.state)] ?? 5;
  return list.slice().sort((a,b) => (og(a)-og(b)) || (sv(b)-sv(a)) || ((scoreOf(b)??-1)-(scoreOf(a)??-1)) || ((a.ping_ms??1e9)-(b.ping_ms??1e9)))[0];
}
$('#btnDedup').onclick = () => {
  if(!rows.length) return toast('لا توجد سيرفرات');
  const groups = {};
  rows.forEach(r => { const g = keyHost(r.host); (groups[g] = groups[g] || []).push(r); });
  const keep = new Set(); let removed = 0, unknown = 0;
  for(const g in groups){
    const list = groups[g];
    if(list.length < 2){ list.forEach(r => keep.add(r.id)); continue; }
    if(!list.some(r => r.unlimited || r.days_left!=null)) unknown++;
    keep.add(bestOf(list).id); removed += list.length - 1;
  }
  if(!removed) return toast('لا توجد سيرفرات مكررة');
  const warn = unknown ? `\n\nتنبيه: ${unknown} مجموعة غير مفحوصة، فسيُبقى منها الأول. يُفضّل الفحص أولاً.` : '';
  if(!confirm(`سيتم حذف ${removed} سيرفراً مكرراً مع إبقاء الأفضل في كل مجموعة (الذي يعمل أولاً، ثم الأطول صلاحية).${warn}\n\nهل تتابع؟`)) return;
  delRows(rows.filter(r => !keep.has(r.id)).map(r => r.id));
  msg(`تم حذف ${removed} سيرفراً مكرراً، مع إبقاء الأفضل في كل مجموعة.`);
};
$('#tb').addEventListener('input', e => {
  const nm = e.target.closest('.namein');
  if(nm){ const r = rows.find(x => x.id === +nm.dataset.id); if(r){ r.title = nm.value; saveSoon(); } return; }
  const nt = e.target.closest('.notein');
  if(nt){ const r = rows.find(x => x.id === +nt.dataset.id); if(r){ r.note = nt.value; saveSoon(); } return; }
  const el = e.target.closest('.datain'); if(!el) return;
  const r = rows.find(x => x.id === +el.dataset.id); if(!r) return;
  const f = el.dataset.f, v = el.value.trim();
  const fk0 = favKey(r);
  if(f === 'host'){
    r.host = v; delete r.base; delete r.scheme_note;
    if(r.type === 'stalker') r.portal = v;
    if(r.type === 'm3u'){ r.m3uurl = v; r.rawM3u = ''; }
  } else if(f === 'username'){
    r.username = v;
    if(r.type === 'stalker') r.mac = v.toUpperCase();
  } else if(f === 'password'){ r.password = v; }
  moveFavKey(fk0, favKey(r), rows.some(x => x!==r && favKey(x)===fk0));
  r.m3u = ''; saveSoon();
});

// ---------------- الترتيب اليدوي بالسحب ----------------
let dragGroup = [];
function manualMode(){ return $('#sort').value==='orig' && filter==='all' && !$('#q').value.trim() && !Object.keys(UI.colf||{}).length; }
$('#tb').addEventListener('dragstart', e => {
  const tr = e.target.closest('tr'); if(!tr) return;
  if(!manualMode()){ e.preventDefault(); toast('للترتيب اليدوي: اختر «يدوي» وأزل البحث والتصفية'); return; }
  if(e.target.closest('input,button,select,a,textarea')){ e.preventDefault(); return; }
  dragId = +tr.dataset.id; tr.classList.add('dragging');
  dragGroup = groupOf(dragId);
  if(dragGroup.length > 1){
    dragGroup.forEach(id => { const t = $('#tb').querySelector(`tr[data-id="${id}"]`); if(t && t!==tr) t.classList.add('dragmate'); });
    try{ const g = document.createElement('div'); g.textContent = `⠿ ${dragGroup.length} سيرفرات`; g.style.cssText = 'position:absolute;top:-99px;background:#3b82f6;color:#fff;padding:6px 12px;border-radius:8px;font:bold 13px sans-serif'; document.body.appendChild(g); e.dataTransfer.setDragImage(g, 10, 10); setTimeout(()=>g.remove(), 0); }catch(x){}
  }
  try{ e.dataTransfer.effectAllowed='move'; e.dataTransfer.setData('text/plain', String(dragId)); }catch(x){}
});
$('#tb').addEventListener('dragover', e => {
  if(dragId==null) return;
  e.preventDefault();
  const tr = e.target.closest('tr'); const dragging = $('#tb').querySelector('tr.dragging');
  if(!tr || !dragging || tr===dragging || tr.classList.contains('dragmate')) return;
  const rect = tr.getBoundingClientRect();
  tr.parentNode.insertBefore(dragging, (e.clientY - rect.top) / rect.height > 0.5 ? tr.nextSibling : tr);
});
$('#tb').addEventListener('drop', e => { e.preventDefault(); });
$('#tb').addEventListener('dragend', () => {
  const dragging = $('#tb').querySelector('tr.dragging');
  if(dragging) dragging.classList.remove('dragging');
  $('#tb').querySelectorAll('tr.dragmate').forEach(t => t.classList.remove('dragmate'));
  if(dragId==null) return;
  const did = dragId; dragId = null;
  const shown = [...$('#tb').querySelectorAll('tr')].map(tr => +tr.dataset.id), inDom = new Set(shown);
  const order = shown.concat(drawList.filter(r => !inDom.has(r.id)).map(r => r.id));        // ما لم يُرسم بعد يبقى في مكانه
  if(dragGroup.length > 1){                               // سحب جماعي: المجموعة كلها متتالية مكان السحب
    const set = new Set(dragGroup), at = order.indexOf(did);
    const target = order.slice(0, at).filter(id => !set.has(id)).length;
    moveBlock(dragGroup, target); dragGroup = [];
    msg('تم نقل السيرفرات المحددة معاً.'); return;
  }
  const pos = {}; order.forEach((id,i) => pos[id]=i);
  rows.sort((a,b) => (pos[a.id]??0) - (pos[b.id]??0));
  render(); saveNow(); msg('تم إعادة الترتيب يدوياً.');
});

// ---------------- نافذة التفاصيل ----------------
const closeOv = id => $(id).classList.remove('on');
async function openDetails(r){
  const t = r.type||'xtream';
  $('#dtHost').textContent = r.host; $('#dt').classList.add('on');
  const cell = (k,v) => `<div><b>${k}</b>${v==null||v===''?'—':v}</div>`;
  const base = [cell('الحالة', esc((ST[r.state]||ST.error)[0])), cell('الانتهاء', esc(r.exp_date || (r.unlimited?'غير محدود':''))), cell('الأيام المتبقية', r.unlimited?'∞':esc(r.days_left ?? '')),
    cell('الاتصالات', (r.max_cons!=null||r.active_cons!=null) ? esc(`${r.active_cons ?? '?'} / ${r.max_cons ?? '?'}`) : ''), cell('تاريخ الإنشاء', esc(r.created||'')), cell('تجريبي', r.trial==null?'':(r.trial?'نعم':'لا')),
    cell('الاستجابة', r.ping_ms!=null ? esc(r.ping_ms)+' ms':''), cell('التقييم', scoreOf(r) ?? ''), cell('نسبة الثبات', relOf(r)!=null ? `${relOf(r)}% (${esc(r.rel.ok)} من ${esc(r.rel.n)} فحصاً${r.rel.since ? ' منذ '+new Date(r.rel.since*1000).toLocaleDateString() : ''})` : 'تظهر بعد 3 فحوص متباعدة'), cell('عدد القنوات', tnum(r.channels)), cell('المنطقة الزمنية', esc(r.server_tz||'')),
    cell('محتوى للكبار', (r.adult ? (r.adult.adult ? '🔞 نعم — ' + esc(r.adult.hits.slice(0,6).join('، ')) : (r.adult.manual ? 'لا (أُزيلت العلامة يدوياً)' : 'لا')) : 'لم يُفحص') +
      (r.adult && r.adult.adult ? ' <button class="sec" id="dtUnAdult" style="padding:2px 8px;font-size:12px">إزالة العلامة</button>' : '') +
      (r.adult && r.adult.manual ? ' <button class="sec" id="dtReAdult" style="padding:2px 8px;font-size:12px">إعادة الفحص التلقائي</button>' : '') +
      (!(r.adult && r.adult.adult) ? ' <button class="sec" id="dtAddAdult" style="padding:2px 8px;font-size:12px">إضافة علامة 🔞</button>' : '')),
    cell('علامة VPN', (vpnShown(r) ? '🛡️ موجودة' : 'لا') + ` <button class="sec" id="dtVpn" style="padding:2px 8px;font-size:12px">${vpnShown(r) ? 'إزالة العلامة' : 'إضافة علامة 🛡️'}</button>`),
    ...(t==='xtream' ? [cell('حالة البث', (QL[qOf(r)] ? QL[qOf(r)][0] : 'لم يُفحص') + ` <button class="sec" id="dtOk" style="padding:2px 8px;font-size:12px">${r.qOk ? 'إلغاء التأكيد والعودة لنتيجة الفحص' : '✅ مؤكد أنه يعمل'}</button>`)] : []),
    cell('العنوان الفعلي', esc(r.base||'')), cell('ملاحظة العنوان', esc(r.scheme_note||''))].join('');
  const hist = (r.hist||[]).slice().reverse().map(h => `<tr><td>${new Date(h.t*1000).toLocaleString()}</td><td>${esc((ST[h.s]||ST.error)[0])}</td><td>${h.e?new Date(h.e*1000).toLocaleDateString():'—'}</td><td>${h.ms!=null?esc(h.ms)+' ms':'—'}</td></tr>`).join('');
  const deep = r.deepRes ? `<h4>الفحص العميق: <span class="b ${(QL[r.quality]||[])[1]||''}">${(QL[r.quality]||['—'])[0]}</span> <span class="small">${esc(r.deepMsg||'')}</span></h4><table class="tbl2"><tr><th>القناة</th><th>نجح</th><th>TTFB</th><th>kbps</th><th>ملاحظة</th></tr>${(r.deepRes.samples||[]).map(s => `<tr><td>${s.pref?'<span title="من قنواتك المحددة">📌</span> ':''}${esc(s.name||'')}</td><td>${s.ok?'✅':'❌'}</td><td>${s.ttfb!=null?esc(s.ttfb)+' ms':'—'}</td><td>${esc(s.kbps ?? '—')}</td><td>${esc(s.why||'')}</td></tr>`).join('')}</table>` : '';
  $('#dtBody').innerHTML = `<div class="mgrid">${base}</div><div id="dtExtra" class="small">⏳ جاري جلب التفاصيل من السيرفر...</div>${deep}
    ${hist ? `<h4>سجل الفحوص</h4><table class="tbl2"><tr><th>الوقت</th><th>الحالة</th><th>الانتهاء</th><th>الاستجابة</th></tr>${hist}</table>` : ''}
    <div class="row" style="margin-top:12px"><button id="dtDeep" class="sec">⚡ فحص بث فعلي الآن</button><button id="dtQr" class="sec">📱 إرسال إلى الجوال</button><button id="dtUa" class="sec">🪪 هوية المشغّل: ${esc(uaName(r.ua))}</button></div>`;
  $('#dtUa').onclick = () => openUa([r]);
  $('#dtQr').onclick = () => openQr(r);
  const okb = $('#dtOk'); if(okb) okb.onclick = () => { setQOk([r], !r.qOk); openDetails(r); };
  const ua1 = $('#dtUnAdult'); if(ua1) ua1.onclick = () => { unAdult([r], true); openDetails(r); };
  const ua3 = $('#dtAddAdult'); if(ua3) ua3.onclick = () => { addAdult([r]); openDetails(r); };
  $('#dtVpn').onclick = () => { setVpnMark([r], !vpnShown(r)); openDetails(r); };
  const ua2 = $('#dtReAdult'); if(ua2) ua2.onclick = async () => { delete r.adult; ua2.disabled = true; await adultOne(r, 20); render(); openDetails(r); };
  $('#dtDeep').disabled = t!=='xtream' || grp(r.state)!=='ok';
  $('#dtDeep').onclick = async () => { $('#dtDeep').disabled = true; await deepOne(r, 20); touch(r); openDetails(r); };
  if(t!=='xtream'){ $('#dtExtra').textContent = ''; return; }
  try{
    const d = await api('/api/details', {host:hostOf(r), username:r.username, password:r.password, proxy:proxyOf(r), ua:r.ua||''});
    if(!$('#dt').classList.contains('on')) return;
    const c = d.counts||{};
    $('#dtExtra').innerHTML = `<div class="mgrid">${cell('قنوات مباشرة', tnum(c.live))}${cell('أفلام', tnum(c.vod))}${cell('مسلسلات', tnum(c.series))}${cell('الدولة', esc(d.country||''))}${cell('IP', esc(d.ip||''))}${cell('HTTPS', d.https==null?'':(d.https?'متاح':'غير متاح'))}${cell('الصيغ', esc((d.formats||[]).join(', ')))}${cell('البروتوكول', esc(d.protocol||''))}</div>${d.error?`<div class="small">${esc(d.error)}</div>`:''}`;
  }catch(e){ $('#dtExtra').textContent = 'تعذر جلب التفاصيل.'; }
}
$('#dtClose').onclick = () => closeOv('#dt');

// ---------------- إضافة سيرفر يدوياً ----------------
function adLabels(){
  const t = $('#adType').value;
  $('#adL1').textContent = t==='stalker' ? 'رابط البوابة (Portal)' : t==='m3u' ? 'رابط M3U' : 'عنوان السيرفر';
  $('#adL2').textContent = t==='stalker' ? 'عنوان MAC' : 'اسم المستخدم';
  $('#adRow3').style.display = t==='xtream' ? '' : 'none';
  $('#adRow2').style.display = t==='m3u' ? 'none' : '';
}
$('#btnAdd').onclick = () => { adLabels(); $('#ad').classList.add('on'); $('#adHost').focus(); };
$('#adType').onchange = adLabels;
$('#adClose').onclick = () => closeOv('#ad');
$('#adGo').onclick = () => {
  const t = $('#adType').value; let host = $('#adHost').value.trim(), u = $('#adUser').value.trim(), p = $('#adPass').value.trim();
  if(!host) return toast('أدخل العنوان');
  if(!/^https?:\/\//i.test(host)) host = 'http://' + host;
  host = host.replace(/\/+$/,'');
  let a;
  if(t==='xtream'){ if(!u||!p) return toast('أدخل المستخدم وكلمة المرور'); a = {type:'xtream', host, username:u, password:p, m3u:`${host}/get.php?username=${encodeURIComponent(u)}&password=${encodeURIComponent(p)}&type=m3u_plus&output=ts`}; }
  else if(t==='stalker'){ if(!u) return toast('أدخل عنوان MAC'); a = {type:'stalker', host, portal:host, mac:u.toUpperCase(), username:u.toUpperCase(), password:''}; }
  else a = {type:'m3u', host, m3uurl:host, username:'', password:''};
  if($('#adName').value.trim()) a.title = $('#adName').value.trim();
  if(rows.some(r => key(r)===key(a))) return toast('هذا السيرفر موجود مسبقاً');
  const r = newRow(a); rows.push(r); unhideNew([r]); closeOv('#ad'); ['#adHost','#adUser','#adPass','#adName'].forEach(s => $(s).value=''); render(); runChecks([r]);
};

// ---------------- الأعمدة ----------------
function colMenu(){
  $('#colmenu').innerHTML = COLS.filter(c => c[3]).map(c => `<label><input type="checkbox" data-c="${c[0]}" ${UI.hidden.includes(c[0])?'':'checked'}> ${COLNAME[c[0]]||c[1]}</label>`).join('');
}
$('#btnCols').onclick = e => { e.stopPropagation(); colMenu(); $('#colmenu').classList.toggle('on'); };
$('#colmenu').onclick = e => e.stopPropagation();
$('#colmenu').onchange = e => {
  const c = e.target.dataset.c; if(!c) return;
  UI.hidden = UI.hidden.filter(x => x!==c); if(!e.target.checked) UI.hidden.push(c);
  render();
};
document.addEventListener('click', () => $('#colmenu').classList.remove('on'));

// قوائم الأزرار المجمعة
document.addEventListener('click', e => {
  const b = e.target.closest('[data-menu]'), id = b && b.dataset.menu;
  document.querySelectorAll('.mlst.on').forEach(m => { if(m.id !== id) m.classList.remove('on'); });
  if(!b) return;
  const m = $('#'+id); m.style.left = m.style.right = m.style.marginTop = ''; m.classList.toggle('on');
  if(m.classList.contains('on')){ const rc = m.getBoundingClientRect(); if(rc.left < 6){ m.style.left = '0'; m.style.right = 'auto'; } else if(rc.right > innerWidth-6){ m.style.right = '0'; m.style.left = 'auto'; }
    const over = rc.bottom - innerHeight + 8; const bt = b.getBoundingClientRect().top;
    if(over > 0) m.style.marginTop = (bt - rc.height > 8 ? -(rc.bottom - bt + 4) : -Math.min(over, rc.top-8)) + 'px'; }
});

// ---------------- إخفاء البيانات عند مشاركة الشاشة ----------------
function applyPriv(){ const on = !!UI.priv; document.body.classList.toggle('priv', on); $('#btnPriv').classList.toggle('on', on); $('#btnPriv').textContent = on ? '👁 إظهار البيانات' : '🙈 إخفاء البيانات'; }
$('#btnPriv').onclick = () => { UI.priv = !UI.priv; applyPriv(); saveSoon(); toast(UI.priv ? 'أُخفيت أسماء المستخدمين وكلمات المرور — تظهر الخانة عند الكتابة فيها فقط' : 'البيانات ظاهرة الآن'); };

// ---------------- التنبيهات ----------------
const nameOf = r => r.title || defaultName(r.host);
function drawBell(){
  const l = UI.alerts || [], n = l.filter(a => !a.read).length;
  $('#bellN').textContent = n; $('#bellN').classList.toggle('on', n > 0);
}
function addAlert(kind, r, text){
  UI.alerts = UI.alerts || [];
  UI.alerts.unshift({t:Date.now(), kind, key:favKey(r), name:nameOf(r), text});
  if(UI.alerts.length > 100) UI.alerts.length = 100;
  drawBell(); saveSoon();
}
function pushNote(title, lines){                              // إشعار واحد يجمع كل ما حدث
  if(SET.notify===false || !lines.length) return;
  const body = lines.slice(0,3).join('\n') + (lines.length > 3 ? `\nو${lines.length-3} غيرها` : '');
  api('/api/notify', {title, body}).catch(()=>{});
}
function checkExpiring(){                                     // مرة عند بلوغ المدة المحددة، ومرة في اليوم الأخير
  const lim = Math.max(1, +SET.notify_days || 3), out = []; UI.alSeen = UI.alSeen || {};
  if(SET.notify===false) return;
  for(const r of rows){
    if(grp(r.state)!=='ok' || r.unlimited || r.days_left==null || r.days_left < 0 || r.days_left > lim) continue;
    const k = favKey(r), stage = r.days_left < 1 ? 2 : 1, was = UI.alSeen[k];
    if(was && was.e===r.exp_ts && was.s >= stage) continue;
    UI.alSeen[k] = {e:r.exp_ts, s:stage};
    const t = r.days_left < 1 ? 'ينتهي خلال 24 ساعة' : r.days_left===1 ? 'ينتهي بعد يوم' : r.days_left===2 ? 'ينتهي بعد يومين' : `ينتهي بعد ${r.days_left} أيام`;
    addAlert('exp', r, t); out.push(`${nameOf(r)}: ${t}`);
  }
  pushNote('⏳ اشتراك يقترب من الانتهاء', out);
}
// بعد كل فحص: من كان يعمل وتوقف؟ في الفحص الدوري نتأكد مرة ثانية قبل الإشعار حتى لا نزعجك بتعثر لحظي
async function afterCheck(list, before, auto){
  const down = () => list.filter(r => before.get(r.id)==='ok' && ['offline','bad','expired'].includes(grp(r.state)));
  let fell = down();
  if(auto && fell.some(r => grp(r.state)==='offline')){
    msg(`${fell.length} سيرفر توقف — إعادة التأكد بعد دقيقة...`);
    await new Promise(z => setTimeout(z, 60000));
    const again = fell.filter(r => rows.includes(r) && grp(r.state)==='offline');
    if(!running && again.length) await runChecks(again, {quiet:true});
    fell = down().filter(r => rows.includes(r));
  }
  fell.forEach(r => addAlert('down', r, grp(r.state)==='expired' ? 'انتهى اشتراكه' : 'توقف عن العمل — '+(r.message||(ST[r.state]||ST.error)[0])));
  if(auto) pushNote('⬇ سيرفر توقف', fell.map(r => `${nameOf(r)}: ${grp(r.state)==='expired' ? 'انتهى الاشتراك' : 'لا يعمل'}`));
  checkExpiring();
}
setInterval(() => { if(!running){ refreshExpiry(rows); checkExpiring(); } }, 1800000);
$('#btnBell').onclick = e => {
  e.stopPropagation(); const m = $('#bellm'); if(m.classList.contains('on')){ m.classList.remove('on'); return; }
  const l = UI.alerts || [], ic = {exp:'⏳', down:'⬇'};
  m.innerHTML = l.length ? l.map(a => `<div class="al" data-k="${esc(a.key)}">${ic[a.kind]||'🔔'} <b class="ltr">${esc(a.name)}</b> — ${esc(a.text)}<div class="small">${esc(new Date(a.t).toLocaleString())}</div></div>`).join('') + '<div class="row"><button class="sec" id="bellClr">🧹 مسح التنبيهات</button></div>'
    : `<div class="small" style="padding:8px">لا توجد تنبيهات. ${+SET.auto_hours ? '' : 'لتصلك تنبيهات التوقف، فعّل «الفحص الدوري» من الإعدادات.'}</div>`;
  l.forEach(a => { a.read = true; }); drawBell(); saveSoon(); m.classList.add('on');
};
$('#bellm').onclick = e => {
  e.stopPropagation();
  if(e.target.id==='bellClr'){ UI.alerts = []; drawBell(); saveSoon(); $('#bellm').classList.remove('on'); return; }
  const a = e.target.closest('.al'); if(!a) return;
  const r = rows.find(x => favKey(x)===a.dataset.k); $('#bellm').classList.remove('on');
  if(!r) return toast('هذا السيرفر لم يعد في القائمة');
  filter = 'all'; $('#q').value = ''; UI.colf = {}; render(); flashRows([r.id]);
};
document.addEventListener('click', () => $('#bellm').classList.remove('on'));

// ---------------- تنظيف مقترح ----------------
function downDays(r){                                         // منذ متى وهو متوقف (حسب سجل الفحوص)
  const h = r.hist || []; let first = null;
  for(let i=h.length-1;i>=0;i--){ if(['active','active_m3u'].includes(h[i].s)) break; first = h[i].t; }
  return first==null ? null : (Date.now()/1000-first)/86400;
}
function cleanCands(){
  const ex = Math.max(0, +$('#clnExp').value||0), of = Math.max(0, +$('#clnOff').value||0), out = [];
  for(const r of rows){
    if(r.qOk) continue; const g = grp(r.state), dd = downDays(r);
    if(g==='expired'){ const n = r.days_left!=null ? -r.days_left : (dd||0); if(n >= ex) out.push([r, r.days_left!=null ? `منتهٍ منذ ${Math.max(0,Math.floor(n))} يوم` : 'منتهٍ']); }
    else if((g==='offline' || g==='bad') && dd!=null && dd >= of) out.push([r, `${g==='bad' ? (ST[r.state]||ST.error)[0] : 'لا يستجيب'} منذ ${dd < 1 ? 'أقل من يوم' : Math.floor(dd)+' يوم'}`]);
  }
  return out;
}
function drawClean(){
  const l = cleanCands();
  $('#clnList').innerHTML = l.length ? l.map(([r,w]) => `<label class="opt" style="padding:5px 2px;border-bottom:1px solid var(--line)"><input type="checkbox" class="cl" value="${r.id}" checked><b class="ltr" style="flex:1;overflow:hidden;text-overflow:ellipsis">${esc(nameOf(r))}</b><span class="ltr small sec-t">${esc(r.username||'')}</span><span class="small">${esc(w)}</span></label>`).join('') : '<div class="small" style="padding:14px;text-align:center">لا يوجد ما يُقترح حذفه بهذه المدة.</div>';
  cntClean();
}
function cntClean(){ const n = document.querySelectorAll('#clnList .cl:checked').length; $('#clnN').textContent = n ? `المحدد: ${n}` : ''; $('#clnGo').disabled = !n; }
$('#btnClean').onclick = () => { if(!rows.length) return toast('لا توجد سيرفرات'); $('#clnm').classList.add('on'); drawClean(); };
$('#clnExp').oninput = $('#clnOff').oninput = drawClean; $('#clnList').onchange = cntClean; $('#clnClose').onclick = () => closeOv('#clnm');
$('#clnGo').onclick = () => { const ids = [...document.querySelectorAll('#clnList .cl:checked')].map(x => +x.value); closeOv('#clnm'); delRows(ids); };

// ---------------- قنواتي: قائمة واحدة من كل السيرفرات ----------------
// UI.my = [{id, name, icon, srcs:[{k:مفتاح السيرفر, id, name, ext, cmd, ou, q, ok, bad}]}]
// الفهرس يُبنى مرة كل ثانية: القوائم الكبيرة تسأل عن السيرفر نفسه آلاف المرات
let rowIdx = {t:0, n:-1, m:new Map()};
function rowEntry(k){
  const now = Date.now();
  if(now-rowIdx.t > 1000 || rowIdx.n !== rows.length){ rowIdx = {t:now, n:rows.length, m:new Map()}; for(const r of rows){ const q = favKey(r); if(!rowIdx.m.has(q)) rowIdx.m.set(q, {r, s:scoreOf(r) ?? 20}); } }
  return rowIdx.m.get(k);
}
const rowOfKey = k => (rowEntry(k)||{}).r;
const Q_PTS = {fhd:12, hd:10, '4k':4, sd:0, hevc:-6, raw:-6};
function mySources(c){                                         // المصادر المتاحة، الأفضل أولاً
  const now = Date.now(), out = [];
  for(const x of c.srcs||[]){
    const en = rowEntry(x.k), r = en && en.r; if(!r || !['ok','pending'].includes(grp(r.state))) continue;
    let p = en.s + (Q_PTS[x.q] ?? 6);
    if(x.same) p -= 60;                                       // حساب آخر على السيرفر نفسه: غالباً يتعطل معه
    if(x.pin) p += 200;
    if(x.ok && now-x.ok < 7*864e5) p += 25;
    if(x.bad){ const m = (now-x.bad)/60000; if(m < 10) p -= 120; else if(m < 1440 && !(x.ok > x.bad)) p -= 25; }
    out.push({x, r, p});
  }
  return out.sort((a,b) => b.p-a.p);
}
const myChan = id => (UI.my||[]).find(c => c.id===id);
const srcId = x => x.k+'|'+(x.ou||x.cmd||x.id);
function myOthers(){ return !!(pv && pv.my && mySources(pv.my.c).some(s => !pv.my.tried.has(srcId(s.x)))); }
async function openMy(){
  pvStop(); PK = null;
  pv = {r:{host:'', username:''}, type:'xtream', sid:'', myMode:true, results:null, tab:'my', view:'list', curSeries:null, episodes:[], cur:null, list:[], data:{live:{cats:{},items:[],loaded:true}}, player:null, hls:null, tries:0, att:0, started:false, txTried:false, forceTx:false, mode:''};
  $('#pvHost').textContent = ''; $('#pvInfo').innerHTML = ''; $('#pvBack').style.display = 'none'; $('#pvQ').value = '';
  $('#pvSrv').style.display = $('#pvGroups').style.display = $('#pvFav').style.display = 'none';
  $('#myGrp').style.display = ''; fillMyCats(UI.myCat);
  $('#myBar').style.display = ''; $('#mySrcRow').style.display = 'none'; $('#pvTx').style.display = CAPS.ffmpeg ? '' : 'none';
  $('#ov').classList.add('on'); tabLabels(); [...$('#pvTabs').children].forEach(t => t.classList.toggle('sel', t.dataset.k==='my')); buildList(); updateFavBtn();
  if((UI.my||[]).length && UI.myKv!==MYKV && rows.some(r => grp(r.state)==='ok')){ UI.myKv = MYKV; mySync(UI.my); }   // المطابقة تحسّنت: ابحث من جديد مرة واحدة
  pvMsg((UI.my||[]).length ? 'اختر قناة — تبدأ من أفضل سيرفر، وإذا انقطعت تنتقل الأداة إلى غيره وحدها.' : 'قائمتك فارغة.');
}
function myLeave(){ PK = null; $('#myBar').style.display = $('#myGrp').style.display = 'none'; $('#pvSrv').style.display = $('#pvGroups').style.display = $('#pvFav').style.display = ''; }
function mySrcList(){
  const m = pv && pv.my; $('#mySrcRow').style.display = pv && pv.myMode && m ? '' : 'none'; if(!m) return;
  $('#mySrc').innerHTML = mySources(m.c).map(({x,r}) => `<option value="${esc(srcId(x))}" ${m.x && srcId(m.x)===srcId(x)?'selected':''}>${esc(nameOf(r))}${r.username ? ' · '+esc(UI.priv ? '•••' : r.username) : ''}${x.q ? ' — '+esc(x.q.toUpperCase()) : ''}${x.pin ? ' 📌' : ''}</option>`).join('');
}
async function playMy(id, sid){
  const c = pv && pv.my && pv.my.auto && pv.my.c.id===id ? pv.my.c : myChan(id); if(!c || !pv) return;
  if(!pv.my || pv.my.c!==c || sid) pv.my = {c, tried:new Set(), rounds:0, x:null};
  const m = pv.my, list = mySources(c);
  const s = sid ? list.find(q => srcId(q.x)===sid) : list.find(q => !m.tried.has(srcId(q.x)));
  if(!s && m.auto){ const o = m.it; pv.my = null; return playItem(o); }
  if(!s){
    pvStop(); pv.cur = {id:'my'+id, my:id, kind:'live', name:c.name}; drawVirtual(); mySrcList();
    pvMsg(list.length ? 'لا يعمل أي مصدر لهذه القناة الآن.' : 'لا يوجد سيرفر يعمل فيه هذه القناة — اضغط 🔄 للبحث عنها من جديد.'); return;
  }
  m.tried.add(srcId(s.x)); m.x = s.x;
  const me = pv, tok = m.tok = {};
  if(m.auto && s.x.k===favKey(pv.r)) return playItem(m.it);          // عاد الدور على السيرفر الأصلي
  pvStop(); if(!m.auto) pv.cur = null; pvLoad(true);
  pvMsg(`جاري التشغيل من ${nameOf(s.r)}...`);
  let reg; try{ reg = await regSrv(s.r); }catch(e){ if(pv===me) pvLoad(false); return pvMsg('تعذر تجهيز السيرفر.'); }
  if(pv!==me || pv.my!==m || m.tok!==tok) return;
  if(m.auto) return playItem({id:s.x.id, name:m.it.name, kind:'live', ext:s.x.ext||'', cmd:s.x.cmd, ou:s.x.ou, icon:m.it.icon||'', base:m.it, px:{r:s.r, type:s.r.type||'xtream', sid:reg}});
  pv.r = s.r; pv.type = s.r.type||'xtream'; pv.sid = reg;
  $('#pvHost').textContent = nameOf(s.r);
  mySrcList();
  playItem({id:s.x.id, name:c.name, kind:'live', ext:s.x.ext||'', cmd:s.x.cmd, ou:s.x.ou, icon:c.icon||'', my:id});
}
// انقطعت القناة: انتقل إلى السيرفر التالي. يعيد false إذا لم يوجد بديل، فيستمر التعافي المعتاد على السيرفر نفسه
function mySwitch(why){
  const m = pv.my; if(!m || pv.recovering) return !!(m && pv.recovering);
  const from = m.x, has = mySources(m.c).length;
  if(from) from.bad = Date.now();
  if(!myOthers()){
    if(has < 2) return false;
    if(++m.rounds > 60){ pvStop(); pvMsg('لا يعمل أي مصدر لهذه القناة الآن — جرّبها لاحقاً.'); return true; }
    m.tried.clear();                                          // جُرّبت كلها: أعد الدورة بعد مهلة متزايدة
    pv.recovering = true; pvStop(); const w = Math.min(30, 3*m.rounds); pvMsg(`لا يعمل أي مصدر حالياً — إعادة المحاولة بعد ${w} ث...`);
    pvTimers.re = pvWait(() => { if(pv && pv.my===m) playMy(m.c.id); }, w*1000); return true;
  }
  pv.recovering = true; pvStop();
  const nx = mySources(m.c).find(s => !m.tried.has(srcId(s.x)));
  toast(`🔀 انقطعت من ${from ? nameOf(rowOfKey(from.k)||{host:''}) : ''} — الانتقال إلى ${nameOf(nx.r)}`, m.auto ? '↩ السيرفر الأصلي' : null, m.auto ? () => { if(pv && pv.my===m){ pv.my = null; playItem(m.it); } } : null, m.auto ? 7000 : 4000);
  pvMsg(`انتقال تلقائي إلى ${nameOf(nx.r)}...`);
  try{ api('/api/log', {op:'add', msg:`${m.auto ? 'القناة' : 'قنواتي'} «${m.c.name}»: انتقال تلقائي — ${why}`}); }catch(e){}
  pvTimers.re = pvWait(() => { if(pv && pv.my===m) playMy(m.c.id); }, 200);
  return true;
}
function myGood(){                                            // المصدر يعمل فعلاً: تذكّره، وافتح المجال للبقية من جديد
  const m = pv.my; if(!m || !m.x) return;
  m.x.ok = Date.now(); delete m.x.bad; m.rounds = 0; m.tried = new Set([srcId(m.x)]); saveSoon();
}
// ---- الانتقال التلقائي عند التشغيل من قائمة سيرفر عادية (يُفعّل من الإعدادات) ----
const canHop = it => !!it.my || !!(pv && pv.my && pv.my.auto && SET.auto_switch!==false && pv.my.it===(it.base||it));
const autoMem = new Map();
async function autoFind(it){                                  // يجهّز البدائل في الخلفية بعد 10 ثوانٍ من المشاهدة
  if(SET.auto_switch===false || !pv || pv.myMode || it.base || pv.my) return;
  const me = pv, hk = favKey(pv.r), home = {k:hk, id:it.id, name:it.name, ext:it.ext, cmd:it.cmd, ou:it.ou}, mk = srcId(home), hh = hostOf(pv.r);
  let mem = autoMem.get(mk);
  if(!mem || Date.now()-mem.t > 1200000){
    const own = (UI.my||[]).find(c => (c.srcs||[]).some(x => srcId(x)===mk));
    let srcs = own ? own.srcs.filter(x => srcId(x)!==mk).map(x => Object.assign({}, x)) : [];
    if(!srcs.length) try{
      const key = (await myKeys([{name:it.name, cat:catNm(it)}]))[0][0];
      const l = rows.filter(r => grp(r.state)==='ok' && favKey(r)!==hk).map(r => ({r, same:hostOf(r)===hh, s:(scoreOf(r)??0)})).sort((a,b) => a.same-b.same || b.s-a.s).slice(0, 15);
      let i = 0;
      const w = async () => { while(i < l.length && srcs.length < 6 && pv===me && pv.cur && (pv.cur.base||pv.cur)===it){
        const {r, same} = l[i++];
        try{ const o = await api('/api/mychan', checkPayload(r, {names:[it.name], keys:{[it.name]:key}, timeout:20})), x = ((o.found||{})[it.name]||[])[0];
          if(x) srcs.push({k:favKey(r), id:x.id, name:x.name, ext:x.ext, cmd:x.cmd, ou:x.ou, q:x.q, same}); }catch(e){}
      } };
      await Promise.all([w(), w()]);
    }catch(e){}
    if(pv!==me || !pv.cur || (pv.cur.base||pv.cur)!==it) return;      // غيّر القناة أثناء البحث
    mem = {t:Date.now(), srcs}; autoMem.set(mk, mem); if(autoMem.size > 60) autoMem.delete(autoMem.keys().next().value);
  }
  if(pv!==me || pv.my || (pv.cur.base||pv.cur)!==it) return;
  const c = {id:'~'+mk, name:it.name, srcs:[home, ...mem.srcs]};
  if(mySources(c).length < 2) return;
  pv.my = {auto:true, it, c, x:home, tried:new Set([mk]), rounds:0};
  if($('#pvMsg').textContent==='يعمل: '+(it.name||'')) pvMsg(`يعمل: ${it.name} — بدائل جاهزة عند الانقطاع: ${mySources(c).length-1}`);
}

const MYKV = 3;                                               // نسخة طريقة توحيد الأسماء: عند تغيّرها تُحسب المفاتيح من جديد
const catNm = it => { const d = pv && pv.data && pv.data.live; return it.cat==null ? '' : String((d && d.cats && d.cats[it.cat]) || it.cat); };
async function myKeys(items){
  let k = []; if(items.length) try{ k = (await api('/api/chankeys', {names:items.map(x => x.name), cats:items.map(x => x.cat||'')})).keys || []; }catch(e){}
  return items.map((x,i) => k[i] || [jnorm(x.name), '']);
}
async function myFixKeys(){
  const old = (UI.my||[]).filter(c => c.kv!==MYKV); if(!old.length) return;
  const k = await myKeys(old); old.forEach((c,i) => { c.key = k[i][0]; c.kv = MYKV; });
}
const isNo = (c, x) => (c.no||[]).includes(srcId(x));
let mySyncing = false, mySyncQ = [];
// حد معقول للمصادر المحفوظة حتى لا يتضخم ملف الجلسة مع القوائم الكبيرة
function myTrim(c){
  const max = (UI.my||[]).length > 200 ? 12 : 30; if((c.srcs||[]).length <= max) return;
  const keep = new Set(c.srcs.filter(x => x.pin || x.own)); for(const s of mySources(c)){ if(keep.size >= max) break; keep.add(s.x); }
  c.srcs = c.srcs.filter(x => keep.has(x));
}
async function mySync(chs, force){                           // يبحث عن القنوات في كل السيرفرات الشغالة
  const list = rows.filter(r => grp(r.state)==='ok'), say = t => { $('#myMsg').textContent = t; };
  if(!chs.length) return;
  if(!list.length){ say('لا توجد سيرفرات شغالة — افحص السيرفرات أولاً.'); return; }
  if(mySyncing){ if(force) return toast('البحث جارٍ بالفعل'); mySyncQ.push(...chs); return; }      // يُبحث عنها بعد انتهاء البحث الجاري
  mySyncing = true; let i = 0, done = 0, fail = 0, drawn = 0; await myFixKeys();
  const names = chs.map(c => c.name), keys = {}, alts = {}; chs.forEach(c => { keys[c.name] = c.key; if((c.alt||[]).length) alts[c.name] = c.alt.map(a => a.key); });
  say(`🔎 البحث في ${list.length} سيرفر...`);
  async function w(){
    while(i < list.length){
      const r = list[i++], k = favKey(r);
      try{
        const o = await api('/api/mychan', checkPayload(r, {names, keys, alts, force:!!force, timeout:25}));
        if(o.found) chs.forEach(c => {
          const old = new Map((c.srcs||[]).filter(x => x.k===k).map(x => [srcId(x), x]));
          const got = (o.found[c.name]||[]).map(x => { const n = {k, id:x.id, name:x.name, ext:x.ext, cmd:x.cmd, ou:x.ou, q:x.q, key:x.key}; const p = old.get(srcId(n)); return p ? Object.assign(p, n) : n; }).filter(x => !isNo(c, x));
          // مصدر مثبّت أو أضافه المستخدم بنفسه يبقى حتى لو اختلف اسمه
          old.forEach((x, id) => { if((x.pin || x.own) && !got.some(g => srcId(g)===id)) got.push(x); });
          c.srcs = (c.srcs||[]).filter(x => x.k!==k).concat(got);
          if(!c.icon){ const ic = (o.found[c.name]||[]).find(x => x.icon); if(ic) c.icon = ic.icon; }
        }); else fail++;
      }catch(e){ fail++; }
      done++; say(`🔎 البحث: ${done}/${list.length}`);
      if(pv && pv.myMode && Date.now()-drawn > 600){ drawn = Date.now(); buildList(); }
    }
  }
  await Promise.all(Array.from({length:Math.min(6, list.length)}, w));
  mySyncing = false; chs.forEach(myTrim); saveSoon();
  const none = chs.filter(c => !mySources(c).length).map(c => c.name);
  say(`✅ انتهى البحث في ${list.length} سيرفر${fail ? ` (${fail} لم يرد)` : ''}${none.length ? ` — لم أجد: ${none.slice(0,5).join('، ')}` : ''}`);
  if(pv && pv.myMode){ fillMyCats(); buildList(); tabLabels(); mySrcList(); }
  if(mySyncQ.length){ const nx = mySyncQ.filter(c => (UI.my||[]).includes(c)); mySyncQ = []; await mySync(nx); }
}
// إضافة قناة أو أكثر. «beIN 1 FHD» و«beIN 1 HD» تصبحان قناة واحدة بمصدرين. يعيد {made:[الجديدة], had:[الموجودة]}
async function myAddMany(items, grps){
  UI.my = UI.my || []; const made = new Set(), had = new Set();
  await myFixKeys(); const keys = await myKeys(items), by = new Map();
  UI.my.forEach(c => (c.alt||[]).forEach(a => by.set(a.key, c))); UI.my.forEach(c => by.set(c.key, c));
  items.forEach((x,i) => {
    const [key, q] = keys[i]; let c = by.get(key);
    if(!c){ c = {id:Date.now().toString(36)+Math.random().toString(36).slice(2,8), key, kv:MYKV, name:String(x.name).trim(), icon:x.icon||'', srcs:[]}; UI.my.push(c); by.set(key, c); made.add(c); }
    else if(!made.has(c)) had.add(c);
    if(x.src){ if(c.no) c.no = c.no.filter(n => n!==srcId(x.src)); if(!c.srcs.some(y => srcId(y)===srcId(x.src))) c.srcs.push(Object.assign({}, x.src, {q, key})); }
    (grps||[]).forEach(g => { c.grps = c.grps || []; if(!c.grps.includes(g)) c.grps.push(g); });
  });
  saveSoon(); return {made:[...made], had:[...had]};
}
async function myAddFlow(items, grps){                        // إضافة + بحث في بقية السيرفرات + رسالة واضحة
  const {made, had} = await myAddMany(items, grps);
  const g = grps && grps.length ? ` في: ${grps.join('، ')}` : '';
  if(pv && pv.myMode){ fillMyCats(); buildList(); tabLabels(); } else drawVirtual();
  const t = [made.length ? `أُضيفت ${made.length===1 ? '«'+made[0].name+'»' : made.length+' قناة'}${g}` : '', had.length ? `${had.length===1 ? '«'+had[0].name+'»' : had.length+' قناة'} موجودة من قبل${g && !made.length ? ' — وُضعت'+g : ''}` : ''].filter(Boolean).join('، و');
  toast(t || 'لا يوجد ما يُضاف', pv && !pv.myMode ? '📺 فتح قنواتي' : null, pv && !pv.myMode ? openMy : null, 7000);
  if(made.length) await mySync(made);
}

// ---- مصادر القناة: ربط أسماء مختلفة يدوياً وفصل المصدر الخاطئ ----
let LN = null;
function openLinks(c){
  LN = {c, res:new Map(), sel:new Set(), run:0}; $('#lnT').textContent = `🔗 مصادر «${c.name}»`; $('#lnQ').value = ''; $('#lnMsg').textContent = '';
  $('#lnk').classList.add('on'); drawLinks(); drawNear(); findNear();
}
function drawLinks(){
  const c = LN.c, ok = new Set(mySources(c).map(s => srcId(s.x)));
  const l = (c.srcs||[]).map((x,i) => ({x, i, r:rowOfKey(x.k)})).filter(e => e.r).sort((a,b) => ok.has(srcId(b.x))-ok.has(srcId(a.x)));
  $('#lnSrc').innerHTML = l.map(({x,i,r}) => `<div class="mgr" data-i="${i}" style="${ok.has(srcId(x))?'':'opacity:.5'}"><span title="${esc(x.name||'')}">${esc(x.name||'')}</span><span class="small">${esc(nameOf(r))}${ok.has(srcId(x))?'':' (لا يعمل الآن)'}</span><button class="sec" data-a="no" title="ليست القناة نفسها">✕ فصل</button></div>`).join('') || '<div class="small" style="padding:8px">لا توجد مصادر بعد.</div>';
  $('#lnAlt').innerHTML = (c.alt||[]).length ? '<span class="small">أسماء ربطتها:</span>' + c.alt.map((a,i) => `<button class="sec" data-i="${i}" title="إلغاء الربط">${esc(a.name)} ✕</button>`).join('') : '';
}
async function findNear(){
  const me = LN, run = ++me.run, c = me.c, text = $('#lnQ').value.trim(), list = rows.filter(r => grp(r.state)==='ok'), say = t => { if(LN===me && me.run===run) $('#lnMsg').textContent = t; };
  me.res = new Map([...me.res].filter(e => me.sel.has(e[0]))); drawNear();
  if(!list.length) return say('لا توجد سيرفرات شغالة — افحص السيرفرات أولاً.');
  await myFixKeys(); const have = [c.key, ...(c.alt||[]).map(a => a.key)]; let i = 0, done = 0, t0 = 0;
  const w = async () => { while(i < list.length && LN===me && me.run===run){
    const r = list[i++], k = favKey(r);
    try{ const o = await api('/api/chnear', checkPayload(r, {have, text, timeout:25}));
      if(LN!==me || me.run!==run) return;
      (o.near||[]).forEach(x => { let g = me.res.get(x.key); if(!g) me.res.set(x.key, g = {key:x.key, name:x.name, cat:x.cat||'', score:0, srcs:[]}); g.score = Math.max(g.score, x.score);
        const n = {k, id:x.id, name:x.name, ext:x.ext, cmd:x.cmd, ou:x.ou, q:x.q, key:x.key}; if(!g.srcs.some(y => srcId(y)===srcId(n))) g.srcs.push(n); });
    }catch(e){}
    done++; say(`🔎 البحث: ${done}/${list.length}`); if(Date.now()-t0 > 500){ t0 = Date.now(); drawNear(); }
  } };
  await Promise.all(Array.from({length:Math.min(6, list.length)}, w));
  if(LN===me && me.run===run){ drawNear(); say(me.res.size ? '' : text ? 'لم أجد اسماً يحتوي هذا النص.' : 'لا توجد أسماء قريبة. اكتب جزءاً من الاسم كما يظهر في السيرفر ثم «بحث».'); }
}
function drawNear(){
  const l = [...LN.res.values()].sort((a,b) => LN.sel.has(b.key)-LN.sel.has(a.key) || b.score-a.score || b.srcs.length-a.srcs.length).slice(0, 80); LN.view = l;
  $('#lnRes').innerHTML = l.map((g,i) => { const sv = [...new Set(g.srcs.map(x => x.k))].map(k => rowOfKey(k)).filter(Boolean).map(nameOf); return `<label class="mgr" data-i="${i}"><input type="checkbox" ${LN.sel.has(g.key)?'checked':''}><span class="nm">${esc(g.name)}${g.cat && /\D/.test(g.cat) ? ` <span class="small">${esc(g.cat)}</span>` : ''}</span><span class="small" title="${esc(sv.join('، '))}">${sv.length===1 ? esc(sv[0]) : 'في '+sv.length+' سيرفر'}</span></label>`; }).join('');
  $('#lnSave').disabled = !LN.sel.size; $('#lnSave').textContent = LN.sel.size ? `🔗 ربط المحدد (${LN.sel.size})` : '🔗 ربط المحدد';
}
const lnDone = () => { saveSoon(); drawLinks(); if(pv && pv.myMode){ buildList(); mySrcList(); } };
$('#lnRes').onchange = e => { const g = LN.view[+e.target.closest('.mgr').dataset.i]; if(e.target.checked) LN.sel.add(g.key); else LN.sel.delete(g.key); $('#lnSave').disabled = !LN.sel.size; $('#lnSave').textContent = LN.sel.size ? `🔗 ربط المحدد (${LN.sel.size})` : '🔗 ربط المحدد'; };
$('#lnSave').onclick = () => {
  const c = LN.c, gs = [...LN.sel].map(k => LN.res.get(k)).filter(Boolean); let n = 0;
  gs.forEach(g => {
    c.alt = (c.alt||[]).filter(a => a.key!==g.key).concat({name:g.name, key:g.key});
    g.srcs.forEach(x => { if(c.no) c.no = c.no.filter(q => q!==srcId(x)); if(!(c.srcs = c.srcs||[]).some(y => srcId(y)===srcId(x))){ c.srcs.push(x); n++; } }); LN.res.delete(g.key);
  });
  LN.sel.clear(); myTrim(c); lnDone(); drawNear(); toast(`تم الربط — أُضيف ${n} مصدر إلى «${c.name}»`);
};
$('#lnSrc').onclick = e => {
  const b = e.target.closest('[data-a=no]'); if(!b) return; const c = LN.c, x = c.srcs[+b.closest('.mgr').dataset.i], id = srcId(x);
  c.srcs = c.srcs.filter(y => y!==x); c.no = [...(c.no||[]).filter(q => q!==id), id].slice(-200); lnDone();
  if(pv && pv.my && pv.my.c===c && pv.my.x===x) playMy(c.id);        // كان يعمل الآن: انتقل إلى مصدر آخر
  toast('فُصل المصدر عن القناة', '↩ تراجع', () => { c.no = c.no.filter(q => q!==id); c.srcs.push(x); saveSoon(); if(LN && LN.c===c) drawLinks(); if(pv && pv.myMode){ buildList(); mySrcList(); } });
};
$('#lnAlt').onclick = e => { const b = e.target.closest('[data-i]'); if(!b) return; const c = LN.c, a = c.alt.splice(+b.dataset.i, 1)[0]; c.srcs = c.srcs.filter(x => x.key!==a.key || x.pin); lnDone(); toast(`أُلغي ربط «${a.name}»`); };
$('#lnGo').onclick = findNear;
$('#lnQ').addEventListener('keydown', e => { if(e.key==='Enter'){ e.preventDefault(); findNear(); } });
const lnClose = () => { LN = null; closeOv('#lnk'); }; $('#lnClose').onclick = lnClose;
$('#myLnk').onclick = () => { if(pv && pv.my) openLinks(pv.my.c); };

// ---- مجموعات قنواتي ----  القناة الواحدة يمكن أن تكون في أكثر من مجموعة (c.grps)
function myGrps(){
  const l = UI.myGrps = UI.myGrps || [], has = new Set(l);
  (UI.my||[]).forEach(c => (c.grps||[]).forEach(g => { if(!has.has(g)){ has.add(g); l.push(g); } }));
  return l;
}
function myShown(){
  const v = $('#pvCat').value, l = UI.my || [];
  return v==='-' ? l.filter(c => !(c.grps||[]).length) : v ? l.filter(c => (c.grps||[]).includes(v.slice(2))) : l;
}
const curGrp = () => { const v = pv && pv.myMode ? $('#pvCat').value : ''; return v && v!=='-' ? v.slice(2) : ''; };
function fillMyCats(want){
  if(!pv || !pv.myMode) return;
  const s = $('#pvCat'), v = want!=null ? want : s.value, l = UI.my || [], gs = myGrps(), cnt = {};
  l.forEach(c => (c.grps||[]).forEach(g => { cnt[g] = (cnt[g]||0)+1; }));
  const none = l.filter(c => !(c.grps||[]).length).length;
  s.innerHTML = `<option value="">كل المجموعات (${l.length})</option>` + gs.map(g => `<option value="g:${esc(g)}">${esc(g)} (${cnt[g]||0})</option>`).join('') + (gs.length && none ? `<option value="-">بدون مجموعة (${none})</option>` : '');
  s.value = [...s.options].some(o => o.value===v) ? v : ''; s.style.display = gs.length ? '' : 'none';
}
const myEmpty = () => !(UI.my||[]).length ? 'اضغط «📂 اختيار عدة قنوات من قائمة سيرفر»، أو اكتب أسماء قنواتك ثم ➕.' : 'لا توجد قنوات في هذه المجموعة — حدد قنوات بزر ☑ ثم اضغط «🏷️ المجموعات».';

let MG = null;                                                // {items:[للإضافة]} أو {chs:[قنوات موجودة]} أو {} للإدارة فقط
function openGrps(o){
  MG = Object.assign({st:new Map(), edit:null}, o);
  const cg = curGrp();
  myGrps().forEach(g => {
    if(MG.chs){ const n = MG.chs.filter(c => (c.grps||[]).includes(g)).length; MG.st.set(g, n===0 ? false : n===MG.chs.length ? true : null); }
    else MG.st.set(g, !!MG.items && g===cg);
  });
  $('#mgNew').value = ''; $('#mgm').classList.add('on'); drawGrps();
}
function drawGrps(){
  const pick = MG.items || MG.chs, n = pick ? pick.length : 0, what = n===1 ? `«${pick[0].name}»` : `${n} قناة`;
  $('#mgT').textContent = MG.items ? `＋ إضافة ${what} إلى قنواتي` : MG.chs ? `🏷️ مجموعات ${what}` : '🏷️ مجموعات قنواتي';
  $('#mgHint').textContent = pick ? 'اختر مجموعة أو أكثر. القناة الواحدة يمكن أن تكون في عدة مجموعات.' + (MG.items ? ' ويمكنك الإضافة دون مجموعة.' : '') : 'أنشئ مجموعاتك ورتّبها. حذف المجموعة لا يحذف قنواتها.';
  const cnt = {}; (UI.my||[]).forEach(c => (c.grps||[]).forEach(g => { cnt[g] = (cnt[g]||0)+1; }));
  $('#mgList').innerHTML = myGrps().map((g,i) => `<div class="mgr" data-i="${i}">${MG.edit===g ? `<input type="text" class="mgE" maxlength="60" value="${esc(g)}"><button data-a="ok">✓</button>`
    : `<label class="opt">${pick ? `<input type="checkbox" class="mgC" ${MG.st.get(g)?'checked':''}>` : ''}<span style="overflow:hidden;text-overflow:ellipsis">${esc(g)}</span> <span class="small">(${cnt[g]||0})</span></label><button class="sec" data-a="up" title="للأعلى">▲</button><button class="sec" data-a="ed" title="تغيير الاسم">✏️</button><button class="sec" data-a="rm" title="حذف المجموعة (تبقى قنواتها)">🗑</button>`}</div>`).join('') || '<div class="small" style="padding:10px;text-align:center">لا توجد مجموعات بعد — اكتب اسماً في الأسفل ثم «➕ إنشاء».</div>';
  if(pick) [...document.querySelectorAll('#mgList .mgr')].forEach(d => { const c = d.querySelector('.mgC'); if(c) c.indeterminate = MG.st.get(myGrps()[+d.dataset.i])===null; });
  const e = $('#mgList .mgE'); if(e){ e.focus(); e.select(); }
  $('#mgSave').textContent = MG.items ? '＋ إضافة' : MG.chs ? '💾 حفظ' : 'تم';
}
const mgRefresh = () => { drawGrps(); if(pv && pv.myMode){ fillMyCats(); buildList(); } saveSoon(); };
function mgCreate(){
  const names = $('#mgNew').value.split(/[,،;\n]+/).map(x => x.trim().slice(0,60)).filter(Boolean); $('#mgNew').value = ''; if(!names.length) return false;
  names.forEach(n => { if(!myGrps().includes(n)) UI.myGrps.push(n); MG.st.set(n, true); });       // الجديدة تُحدد تلقائياً
  mgRefresh(); return true;
}
function mgRename(g, n){
  n = n.trim().slice(0,60); MG.edit = null; if(!n || n===g) return drawGrps();
  const cur = $('#pvCat').value, l = myGrps(), i = l.indexOf(g), ex = l.includes(n);           // اسم موجود = دمج المجموعتين
  if(ex) l.splice(i, 1); else l[i] = n;
  (UI.my||[]).forEach(c => { if((c.grps||[]).includes(g)) c.grps = [...new Set(c.grps.map(x => x===g ? n : x))]; });
  const a = MG.st.get(g), b = MG.st.get(n); MG.st.delete(g); MG.st.set(n, ex && a!==b ? null : a);
  if(pv && pv.myMode && cur==='g:'+g){ UI.myCat = 'g:'+n; fillMyCats(UI.myCat); }
  mgRefresh();
}
$('#mgAdd').onclick = mgCreate;
$('#mgNew').addEventListener('keydown', e => { if(e.key==='Enter'){ e.preventDefault(); mgCreate(); } });
$('#mgList').onclick = e => {
  const b = e.target.closest('[data-a]'); if(!b) return; const l = myGrps(), i = +b.closest('.mgr').dataset.i, g = l[i], a = b.dataset.a;
  if(a==='ed'){ MG.edit = g; drawGrps(); }
  else if(a==='ok') mgRename(g, $('#mgList .mgE').value);
  else if(a==='up'){ if(i){ l.splice(i,1); l.splice(i-1,0,g); mgRefresh(); } }
  else if(a==='rm'){
    const had = (UI.my||[]).filter(c => (c.grps||[]).includes(g)); l.splice(i,1); had.forEach(c => { c.grps = c.grps.filter(x => x!==g); }); mgRefresh();
    toast(`حُذفت مجموعة «${g}» وبقيت قنواتها`, '↩ تراجع', () => { UI.myGrps.splice(i,0,g); had.forEach(c => { (c.grps = c.grps || []).push(g); }); if(pv && pv.myMode){ fillMyCats(); buildList(); } if($('#mgm').classList.contains('on')) drawGrps(); saveSoon(); });
  }
};
$('#mgList').onchange = e => { if(e.target.classList.contains('mgC')) MG.st.set(myGrps()[+e.target.closest('.mgr').dataset.i], e.target.checked); };
$('#mgList').addEventListener('keydown', e => { if(e.key==='Enter' && e.target.classList.contains('mgE')){ e.preventDefault(); mgRename(MG.edit, e.target.value); } });
$('#mgClose').onclick = () => closeOv('#mgm');
$('#mgSave').onclick = () => {
  if($('#mgNew').value.trim()) mgCreate();                    // كتب الاسم ونسي «إنشاء»
  const on = myGrps().filter(g => MG.st.get(g)===true), off = myGrps().filter(g => MG.st.get(g)===false); closeOv('#mgm');
  if(MG.items){ const it = MG.items; pkEnd(); return myAddFlow(it, on); }
  if(MG.chs){
    MG.chs.forEach(c => { c.grps = [...new Set([...(c.grps||[]).filter(g => !off.includes(g)), ...on])]; });
    pkEnd(); saveSoon(); if(pv && pv.myMode){ fillMyCats(); buildList(); } toast('تم حفظ المجموعات');
  }
};
$('#myGrp').onclick = () => openGrps({});
$('#myTag').onclick = () => { if(pv && pv.my) openGrps({chs:[pv.my.c]}); };

// ---- تحديد عدة قنوات ----  PK = {map: المفتاح -> القناة، last: آخر صف للتحديد المتتابع بزر Shift}
const canPick = it => pv.myMode ? !!it.my : pv.view==='list' && !isFolder(it) && isLiveItem(it);
const pkKey = it => pv.myMode ? it.my : favKey(pv.r)+'|'+itemKey(it);
const pkItem = it => pv.myMode ? myChan(it.my) : {name:it.name, cat:catNm(it), icon:it.icon||'', src:{k:favKey(pv.r), id:it.id, name:it.name, ext:it.ext, cmd:it.cmd, ou:it.ou, own:true}};
function pkBar(){
  $('#pkBtn').classList.toggle('on', !!PK); $('#pkBar').style.display = PK ? '' : 'none'; if(!PK || !pv) return;
  const vis = pv.list.filter(e => e.it && canPick(e.it)), all = vis.length && vis.every(e => PK.map.has(pkKey(e.it))), n = PK.map.size;
  $('#pkAll').textContent = all ? 'إلغاء تحديد المعروض' : `تحديد كل المعروض (${vis.length})`; $('#pkAll').disabled = !vis.length;
  $('#pkAdd').textContent = pv.myMode ? `🏷️ المجموعات (${n})` : `＋ أضف إلى قنواتي (${n})`; $('#pkAdd').disabled = $('#pkDel').disabled = !n;
  $('#pkDel').style.display = pv.myMode ? '' : 'none';
}
function pkEnd(){ PK = null; if(pv) drawVirtual(); else pkBar(); }
function pkToggle(i, ev){
  const it = pv.list[i].it; if(!canPick(it)) return toast('يمكن تحديد القنوات المباشرة فقط');
  const on = !PK.map.has(pkKey(it)), a = ev && ev.shiftKey && PK.last!=null ? Math.min(PK.last, i) : i, b = ev && ev.shiftKey && PK.last!=null ? Math.max(PK.last, i) : i;
  for(let j=a;j<=b;j++){ const e = pv.list[j]; if(!e || !e.it || !canPick(e.it)) continue; if(on) PK.map.set(pkKey(e.it), pkItem(e.it)); else PK.map.delete(pkKey(e.it)); }
  PK.last = i; drawVirtual();
}
$('#pkBtn').onclick = () => { if(!pv) return; if(PK) return pkEnd(); PK = {map:new Map(), last:null}; drawVirtual(); };
$('#pkOff').onclick = pkEnd;
$('#pkAll').onclick = () => {
  const vis = pv.list.filter(e => e.it && canPick(e.it)).map(e => e.it), all = vis.every(it => PK.map.has(pkKey(it)));
  vis.forEach(it => { if(all) PK.map.delete(pkKey(it)); else PK.map.set(pkKey(it), pkItem(it)); }); drawVirtual();
};
$('#pkAdd').onclick = () => { const l = [...PK.map.values()].filter(Boolean); if(!l.length) return; openGrps(pv.myMode ? {chs:l} : {items:l}); };
$('#pkDel').onclick = () => { const l = [...PK.map.values()].filter(Boolean); if(pv.myMode && l.length) myRemove(l); };
$('#myPick').onclick = async () => {
  const best = rows.filter(r => grp(r.state)==='ok').sort((a,b) => (scoreOf(b)??0)-(scoreOf(a)??0))[0];
  if(!best) return toast('لا توجد سيرفرات شغالة — افحص السيرفرات أولاً');
  const p = openPlayer(best); PK = {map:new Map(), last:null}; await p;
  if(pv && PK && !pv.myMode){ drawVirtual(); pvMsg('حدد القنوات من القائمة ثم اضغط «＋ أضف إلى قنواتي». يمكنك البحث أو تغيير السيرفر والتحديد يبقى كما هو.'); }
};
function myRemove(l){                                         // حذف قناة أو أكثر مع إمكانية التراجع
  const before = UI.my.slice(), gone = new Set(l);
  if(pv && pv.my && gone.has(pv.my.c)){ pvStop(); pv.cur = null; pv.my = null; pvMsg('حُذفت من قنواتي.'); }
  UI.my = UI.my.filter(c => !gone.has(c)); const red = () => { saveSoon(); if(pv && pv.myMode){ fillMyCats(); buildList(); tabLabels(); mySrcList(); } };
  PK = null; red();
  toast(l.length===1 ? `حُذفت «${l[0].name}» من قنواتي` : `حُذفت ${l.length} قناة من قنواتي`, '↩ تراجع', () => { const now = UI.my; UI.my = before.concat(now.filter(c => !before.includes(c))); red(); });
}
$('#btnMy').onclick = openMy;
$('#myAdd').onclick = () => {
  const names = $('#myNew').value.split(/[,،;\n]+/).map(x => x.trim()).filter(x => jnorm(x).length >= 2); if(!names.length) return toast('اكتب اسم القناة');
  $('#myNew').value = ''; myAddFlow(names.map(name => ({name})), curGrp() ? [curGrp()] : []);
};
$('#myNew').addEventListener('keydown', e => { e.stopPropagation(); if(e.key==='Enter'){ e.preventDefault(); $('#myAdd').click(); } });
$('#mySrc').onchange = () => {
  const m = pv && pv.my; if(!m) return; const id = $('#mySrc').value;
  m.c.srcs.forEach(x => { if(srcId(x)===id) x.pin = true; else delete x.pin; }); saveSoon(); playMy(m.c.id, id);
};
$('#myDel').onclick = () => { const m = pv && pv.my; if(m) myRemove([m.c]); };
const myMove = d => {                                         // داخل المجموعة المعروضة: بدّل المكان مع جارتها الظاهرة
  const m = pv && pv.my; if(!m) return; const l = UI.my, vis = myShown(), o = vis[vis.indexOf(m.c)+d]; if(!vis.includes(m.c) || !o) return;
  const i = l.indexOf(m.c); l.splice(i, 1); l.splice(l.indexOf(o)+(d>0?1:0), 0, m.c); buildList(); saveSoon();
};
$('#myUp').onclick = () => myMove(-1); $('#myDn').onclick = () => myMove(1);
$('#pvMyAdd').onclick = () => {
  if(!pv || !pv.cur || pv.myMode) return; const x = pkItem(pv.cur.base || pv.cur);
  if(myGrps().length) openGrps({items:[x]}); else myAddFlow([x], []);
};

// ---------------- رمز للجوال ----------------
let qrT = [];
async function drawQr(){
  const t = qrT[+$('#qrKind').value]; $('#qrBox').innerHTML = '⏳';
  try{
    const o = await api('/api/qr', {text:t[1]}); if(!o.ok) throw new Error(o.error);
    const n = o.rows.length, q = 3; let d = '';
    o.rows.forEach((r,y) => { for(const m of r.matchAll(/1+/g)) d += `M${m.index+q} ${y+q}h${m[0].length}v1h-${m[0].length}z`; });
    $('#qrBox').innerHTML = `<svg viewBox="0 0 ${n+2*q} ${n+2*q}" shape-rendering="crispEdges" style="width:100%;display:block"><path fill="#fff" d="M0 0h${n+2*q}v${n+2*q}H0z"/><path fill="#000" d="${d}"/></svg>`;
  }catch(e){ $('#qrBox').innerHTML = `<span style="color:#b91c1c">${esc(e.message||'تعذّر إنشاء الرمز')}</span>`; }
}
function openQr(r){
  const t = r.type||'xtream';
  qrT = t==='stalker' ? [['بيانات البوابة', `Portal: ${r.portal||r.host}\nMAC: ${r.mac||r.username}`]] : t==='m3u' ? [['رابط القائمة', r.m3uurl||r.host]]
    : [['رابط القائمة (M3U) — لأي مشغّل', m3uOf(r)], ['بيانات الدخول (Xtream) — للكتابة أو النسخ', `Server: ${hostOf(r)}\nUsername: ${r.username}\nPassword: ${r.password}`]];
  $('#qrKind').innerHTML = qrT.map((x,i) => `<option value="${i}">${esc(x[0])}</option>`).join(''); $('#qrKind').style.display = qrT.length > 1 ? '' : 'none';
  $('#qrm').classList.add('on'); drawQr();
}
$('#qrKind').onchange = drawQr; $('#qrClose').onclick = () => { closeOv('#qrm'); $('#qrBox').innerHTML = ''; };

// ---------------- القفل ----------------
let lockDone = null;
async function waitUnlock(){                                  // قبل استعادة الجلسة: هل البيانات مقفلة؟
  let st = {}; try{ st = await api('/api/lock', {op:'status'}); }catch(e){}
  $('#btnLock').style.display = st.enabled ? '' : 'none';
  if(!st.locked) return;
  document.body.classList.add('lk'); $('#lockm').classList.add('on'); setTimeout(() => $('#lkPin').focus(), 100);
  await new Promise(z => { lockDone = z; });
  document.body.classList.remove('lk'); $('#lockm').classList.remove('on');
}
$('#lkGo').onclick = async () => {
  const p = $('#lkPin').value; if(!p) return; $('#lkGo').disabled = true; $('#lkMsg').textContent = '⏳';
  let r; try{ r = await api('/api/lock', {op:'open', pin:p}); }catch(e){ r = {ok:false, error:'تعذر الاتصال بالأداة'}; }
  $('#lkGo').disabled = false; $('#lkPin').value = '';
  if(r.ok){ $('#lkMsg').textContent = ''; if(lockDone) lockDone(); } else { $('#lkMsg').textContent = '⚠️ ' + (r.error||''); $('#lkPin').focus(); }
};
$('#lkPin').addEventListener('keydown', e => { e.stopPropagation(); if(e.key==='Enter') $('#lkGo').click(); });
$('#lkForgot').onclick = async () => {
  if(!confirm('بدون الرقم السري لا يمكن فتح القائمة المقفلة.\n\nهل تبدأ بقائمة فارغة؟ الملفات المقفلة تُنقل إلى مجلد جانبي داخل مجلد البيانات، ولا تُحذف.')) return;
  const r = await api('/api/lock', {op:'reset', confirm:'RESET'}); if(r.ok) location.reload();
};
$('#btnLock').onclick = async () => { pvStop(); await saveNow(); sessRev = null; await api('/api/lock', {op:'now'}); location.reload(); };
$('#sLockGo').onclick = async () => {
  const on = !!CAPS.lock, p = $('#sPin').value, say = t => { $('#sLockMsg').textContent = t; };
  if(!on && p !== $('#sPin2').value) return say('⚠️ الرقمان غير متطابقين');
  if(!p) return say('⚠️ اكتب الرقم السري');
  say('⏳'); if(!on) await saveNow();
  const r = await api('/api/lock', {op:on ? 'disable' : 'enable', pin:p});
  $('#sPin').value = $('#sPin2').value = '';
  if(!r.ok) return say('⚠️ ' + (r.error||'تعذّر التنفيذ'));
  CAPS.lock = r.enabled; fillSettings(); $('#btnLock').style.display = r.enabled ? '' : 'none'; say(r.enabled ? '✅ القفل مفعّل' : '✅ أُلغي القفل');
};

// ---------------- الإعدادات / السجل / التحديث ----------------
async function loadSettings(){
  try{
    const r = await api('/api/settings', {});
    SET = Object.assign(SET, r.settings||{}); CAPS = r.caps || {};
  }catch(e){}
  if(SET.timeout) $('#tmo').value = SET.timeout;
  if(SET.conc) $('#conc').value = SET.conc;
  if(SET.deep_default) $('#deep').checked = true;
  if(SET.count_default) $('#countch').checked = true;
  $('#noport').checked = SET.noport!==false;
}
function fillSettings(){
  $('#sTmo').value = SET.timeout; $('#sConc').value = SET.conc; $('#sDom').value = SET.per_domain; $('#sAuto').value = SET.auto_hours;
  $('#sTestCh').value = SET.test_channels || ''; $('#sDeep').checked = !!SET.deep_default; $('#sCount').checked = !!SET.count_default; $('#sNoport').checked = SET.noport!==false; $('#sAdult').checked = SET.adult_scan!==false; $('#sEngine').value = SET.window_engine || 'auto'; $('#sUaAuto').checked = SET.ua_auto!==false; $('#sUpd').checked = SET.updates!==false; $('#sNotify').checked = SET.notify!==false; $('#sNotDays').value = SET.notify_days || 3; $('#sGpu').checked = SET.gpu!==false; $('#sSwitch').checked = SET.auto_switch!==false;
  $('#sPin2').style.display = CAPS.lock ? 'none' : ''; $('#sLockGo').textContent = CAPS.lock ? 'إلغاء القفل' : 'تفعيل القفل'; $('#sLockMsg').textContent = CAPS.lock ? 'القفل مفعّل' : '';
  $('#sPlayer').value = SET.ext_player || 'auto'; $('#sPlayerPath').value = SET.ext_player_path || ''; $('#sDirect').checked = !!SET.ext_direct; $('#sFfmpeg').value = SET.ffmpeg_path || '';
  const f = (n,p) => `${n}: ${p ? '✅' : '—'}`;
  $('#sCaps').textContent = `الأدوات المكتشفة — ${f('ffmpeg',CAPS.ffmpeg)} | ${CAPS.gpu==null ? '' : 'كرت الشاشة: '+(CAPS.gpu ? '✅' : '—')+' | '}${f('VLC',CAPS.vlc)} | ${f('mpv',CAPS.mpv)}${CAPS.iina!==undefined&&CAPS.platform==='darwin'?' | '+f('IINA',CAPS.iina):''}${CAPS.platform&&CAPS.platform.startsWith('win')?' | '+f('PotPlayer',CAPS.potplayer):''}`;
  $('#sDir').textContent = 'مجلد البيانات: ' + (CAPS.data_dir||'') + ' — الإصدار ' + (CAPS.version||'');
}
$('#btnSet').onclick = async () => { await loadSettings(); fillSettings(); $('#st').classList.add('on'); };
$('#stClose').onclick = () => closeOv('#st');
$('#sNotTest').onclick = async () => { let ok = false; try{ ok = (await api('/api/notify', {title:'Mo IPTV Checker', body:'هكذا ستصلك التنبيهات.'})).ok; }catch(e){} toast(ok ? 'أُرسل الإشعار — إن لم يظهر فاسمح بالإشعارات من إعدادات النظام' : 'تعذّر إظهار الإشعار من النظام — التنبيهات ستظهر داخل البرنامج في 🔔', null, null, 6000); };
$('#proxyChip').onclick = async () => { await loadSettings(); fillSettings(); $('#st').classList.add('on'); $('#secProxy').scrollIntoView({block:'center'}); };
$('#sUpdNow').onclick = () => { closeOv('#st'); checkUpdate(true); };
$('#sRestore').onclick = async () => {
  $('#bkm').classList.add('on'); $('#bkmTb').innerHTML = '<tr><td>⏳</td></tr>';
  let r; try{ r = await api('/api/session', {op:'backups'}); }catch(e){ r = {items:[]}; }
  const items = r.items || [];
  $('#bkmTb').innerHTML = items.length ? '<tr><th>الوقت</th><th>عدد السيرفرات</th><th></th></tr>' + items.map(x =>
    `<tr><td>${esc(new Date(x.time*1000).toLocaleString())}</td><td>${x.rows}</td><td><button class="sec" data-n="${esc(x.name)}">استعادة</button></td></tr>`).join('')
    : '<tr><td>لا توجد نسخ محفوظة بعد — تُنشأ تلقائياً أثناء استخدام البرنامج.</td></tr>';
};
$('#bkmClose').onclick = () => closeOv('#bkm');
$('#bkmTb').onclick = async e => {
  const b = e.target.closest('[data-n]'); if(!b) return;
  let r; try{ r = await api('/api/session', {op:'restore', name:b.dataset.n}); }catch(e){ return toast('تعذّرت الاستعادة'); }
  const d = r && r.data; if(!d || !Array.isArray(d.rows)) return toast('النسخة تالفة');
  const old = rows;
  rows = d.rows.filter(isObj).map(x => cleanRow(x)); refreshExpiry(rows); seq = Math.max(seq, d.seq||0, ...rows.map(x => x.id||0));
  closeOv('#bkm'); closeOv('#st'); render(); saveNow();
  toast(`تمت استعادة ${rows.length} سيرفر`, '↩ تراجع', () => { rows = old; render(); saveNow(); }, 15000);
};
$('#sSave').onclick = async () => {
  const d = {timeout:+$('#sTmo').value||15, conc:+$('#sConc').value||8, per_domain:+$('#sDom').value||2, auto_hours:+$('#sAuto').value||0,
    test_channels:$('#sTestCh').value.trim(), deep_default:$('#sDeep').checked, count_default:$('#sCount').checked, noport:$('#sNoport').checked, adult_scan:$('#sAdult').checked, window_engine:$('#sEngine').value, ua_auto:$('#sUaAuto').checked, updates:$('#sUpd').checked, notify:$('#sNotify').checked, notify_days:Math.max(1, +$('#sNotDays').value||3), gpu:$('#sGpu').checked, auto_switch:$('#sSwitch').checked, ext_player:$('#sPlayer').value,
    ext_player_path:$('#sPlayerPath').value.trim(), ext_direct:$('#sDirect').checked, ffmpeg_path:$('#sFfmpeg').value.trim()};
  try{ const r = await api('/api/settings', {op:'set', data:d}); SET = Object.assign(SET, r.settings||d); CAPS = r.caps||CAPS; }catch(e){ return toast('تعذر الحفظ'); }
  $('#tmo').value = SET.timeout; $('#conc').value = SET.conc; $('#noport').checked = SET.noport!==false; render(); closeOv('#st'); toast('تم حفظ الإعدادات');
};
async function showLog(clear){
  $('#lg').classList.add('on');
  try{
    const r = await api('/api/log', clear ? {op:'clear'} : {});
    $('#lgTb').innerHTML = '<tr><th>الوقت</th><th>النوع</th><th>الرسالة</th></tr>' + (r.items||[]).slice().reverse().map(x => `<tr><td>${esc(x.t)}</td><td>${esc(x.k)}</td><td>${esc(x.m)}</td></tr>`).join('');
  }catch(e){ $('#lgTb').innerHTML = '<tr><td>تعذر جلب السجل</td></tr>'; }
}
$('#btnLog').onclick = () => showLog(false);
$('#lgRefresh').onclick = () => showLog(false);
$('#lgClear').onclick = () => showLog(true);
$('#lgClose').onclick = () => closeOv('#lg');
$('#lgCopy').onclick = () => { copyText([...$('#lgTb').querySelectorAll('tr')].map(tr => [...tr.children].map(td => td.textContent).join('\t')).join('\n')); toast('تم نسخ السجل'); };
async function checkUpdate(force){
  if(SET.updates===false && !force) return;
  try{
    const u = await api('/api/update_check', {force:!!force});
    const el = $('#upd');
    if(u && u.newer){
      el.innerHTML = `🔔 يتوفر إصدار أحدث <b class="ltr">${esc(u.version)}</b> (الحالي <span class="ltr">${esc(CAPS.version||'')}</span>) — ` +
        (u.auto ? `<button id="updGo">⬇️ حدّث الآن</button> ` : '') +
        `<a href="${esc(u.url)}" target="_blank" rel="noopener" style="color:#93c5fd">صفحة الإصدار</a> <span id="updSt" class="small"></span>`;
      el.classList.add('on');
      if(u.auto) $('#updGo').onclick = runUpdate;
    } else if(force){ toast(u && u.error ? '⚠️ ' + u.error : 'أنت تستخدم أحدث إصدار', null, null, u && u.error ? 6000 : 0); }
  }catch(e){ if(force) toast('تعذّر التحقق من التحديثات'); }
}
async function runUpdate(){
  $('#updGo').disabled = true;
  try{ await saveNow(); }catch(e){}
  let st;
  try{ st = await api('/api/update_apply', {}); }catch(e){ $('#updSt').textContent = 'تعذّر بدء التحديث'; $('#updGo').disabled = false; return; }
  const tick = async () => {
    try{ st = await api('/api/update_status', {}); }catch(e){ $('#updSt').textContent = '🔄 جاري إعادة التشغيل... يمكنك إغلاق هذه النافذة إن لم تُغلق تلقائياً.'; return; }
    if(st.stage==='error'){ $('#updSt').textContent = '⚠️ ' + st.error; $('#updGo').disabled = false; return; }
    $('#updSt').textContent = (st.msg||'') + (st.stage==='download' ? ` ${st.pct||0}%` : '');
    setTimeout(tick, 700);
  };
  tick();
}

// ---------------- حفظ الجلسة واستعادتها ----------------
let saveT = 0, lastSaved = '';
function sessionData(){
  return {v:1, text:$('#inp').value, sort:$('#sort').value, filter, ui:UI, seq,
    rows: rows.map(r => { const o = Object.assign({}, r); delete o.deepBusy; delete o.sel; if(o.state==='checking') o.state='pending';
      if(o.chs){ o.chs = Object.assign({}, o.chs, {matches:(o.chs.matches||[]).slice(0,60)}); if(o.chs.busy) delete o.chs; } return o; })};
}
let sessRev = null, sessStale = false;                       // null حتى تُستعاد الجلسة — يمنع حفظ قائمة فارغة فوق المحفوظة
function saveSoon(){ clearTimeout(saveT); saveT = setTimeout(saveNow, 600); }
const SESS_CID = Math.random().toString(36).slice(2) + Date.now().toString(36);   // معرّف هذه النافذة
function sessBody(){ return JSON.stringify({op:'save', rev:sessRev, cid:SESS_CID, data:sessionData()}); }
function onSaved(r){
  if(r && r.rev != null && r.ok) sessRev = r.rev;
  if(r && r.conflict && !sessStale){
    sessStale = true;
    toast('القائمة عُدّلت من نافذة أخرى للبرنامج — أعد التحميل لعرض أحدث نسخة', '🔄 إعادة التحميل', () => location.reload(), 30000);
  }
}
function saveSync(){                                          // حفظ متزامن لحظة الإغلاق (تستدعيه النافذة المستقلة)
  if(sessRev === null || sessStale) return 'skip';
  try{ const x = new XMLHttpRequest(); x.open('POST', '/api/session', false); x.setRequestHeader('Content-Type','application/json'); x.setRequestHeader('X-IPTV-Checker','1'); x.send(sessBody()); onSaved(JSON.parse(x.responseText||'{}')); return 'ok'; }catch(e){ return 'err'; }
}
function saveBeacon(){ if(sessRev === null || sessStale) return; try{ navigator.sendBeacon('/api/session?t='+window.__TOKEN__, new Blob([sessBody()], {type:'application/json'})); }catch(e){} }
document.addEventListener('visibilitychange', () => { if(document.visibilityState==='hidden') saveBeacon(); });
window.addEventListener('beforeunload', saveBeacon);
let saveChain = Promise.resolve();
function saveNow(){                                           // الحفظات تُرسل واحداً تلو الآخر
  saveChain = saveChain.then(async () => {
    if(sessRev === null || sessStale) return;
    try{ const s = JSON.stringify(sessionData()); if(s===lastSaved) return; lastSaved = s; onSaved(await api('/api/session', {op:'save', rev:sessRev, cid:SESS_CID, data:JSON.parse(s)})); }catch(e){}
  });
  return saveChain;
}
setInterval(() => { fetch('/api/ping', {method:'POST', headers:{'X-IPTV-Checker':'1'}, body:'{}'}).catch(()=>{}); }, 10000);
window.addEventListener('pagehide', () => {
  saveBeacon();
  try{ navigator.sendBeacon('/api/bye?t='+window.__TOKEN__, new Blob(['{}'], {type:'application/json'})); }catch(e){}
});
async function restoreSession(){
  try{
    const r = await api('/api/session', {});
    sessRev = r.rev || 0;
    const d = r.data; if(!d) return;
    if(d.ui) UI = Object.assign(UI, d.ui, {hidden:Array.isArray(d.ui.hidden)?d.ui.hidden:UI.hidden});
    if(Array.isArray(d.rows) && d.rows.length){
      rows = d.rows.filter(isObj).map(x => cleanRow(x)); refreshExpiry(rows); seq = Math.max(d.seq||0, ...rows.map(x => x.id||0));
      if(d.sort) $('#sort').value = d.sort; if(d.filter) filter = d.filter;
      toast(`تمت استعادة الجلسة السابقة (${rows.length} سيرفر)`, '🗑 ابدأ من جديد', () => {
        if(!confirm(`سيتم مسح كل السيرفرات (${rows.length}) من القائمة.\nيمكنك التراجع مباشرة بعدها، أو استعادتها لاحقاً من الإعدادات ← استعادة جلسة سابقة.\n\nهل تتابع؟`)) return;
        const old = rows; rows = []; render(); saveNow();
        toast('تم مسح القائمة', '↩ تراجع', () => { rows = old; render(); saveNow(); toast('تمت استعادة السيرفرات'); }, 15000);
      });
    }
    if(d.text && !$('#inp').value) $('#inp').value = d.text;
    if(UI.chq) $('#chq').value = UI.chq;
    if(Array.isArray(UI.chKinds)){ $('#chkLive').checked = UI.chKinds.includes('live'); $('#chkVod').checked = UI.chKinds.includes('vod'); $('#chkSeries').checked = UI.chKinds.includes('series'); }
    renderChSaved(); applyPriv(); drawBell(); setTimeout(checkExpiring, 4000);
    setTimeout(() => { try{ lastSaved = JSON.stringify(sessionData()); }catch(e){} }, 0);   // لا تحفظ نسخة لم تتغير
  }catch(e){ if(sessRev === null) sessRev = 0; }
}

// ---------------- فحص دوري تلقائي ----------------
setInterval(() => {
  const h = +SET.auto_hours || 0; if(!h || running || !rows.length || watching()) return;       // لا فحص أثناء المشاهدة
  if(Date.now() - (UI.lastAuto||0) >= h*3600*1000){ UI.lastAuto = Date.now(); msg('فحص دوري تلقائي...'); runChecks(rows.slice(), {auto:true}); }
}, 60000);

// ---------------- اختصارات لوحة المفاتيح ----------------
document.addEventListener('keydown', e => {
  if(document.body.classList.contains('lk')) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName||'');
  if(e.key==='Escape'){
    if(document.body.classList.contains('nfs')){ $('#pvFs').click(); return; }
    if($('#qrm').classList.contains('on')) return closeOv('#qrm');
    if($('#fmenu').classList.contains('on')) return closeFMenu();
    if($('#grpm').classList.contains('on')) return closeOv('#grpm');
    if($('#mgm').classList.contains('on')) return closeOv('#mgm');
    if($('#lnk').classList.contains('on')) return lnClose();
    if($('#ov').classList.contains('on') && PK) return pkEnd();
    if($('#ov').classList.contains('on')) return pvClose();
    for(const id of ['#qrm','#clnm','#bkm','#grpm','#uam','#dt','#ad','#st','#lg','#chm']) if($(id).classList.contains('on')){ closeOv(id); return; }
    return;
  }
  if((e.ctrlKey||e.metaKey) && e.key==='Enter' && !running){ e.preventDefault(); $('#btnGo').click(); return; }
  if(!pv || !$('#ov').classList.contains('on') || typing) return;
  const v = $('#pvVideo');
  if(e.key==='ArrowDown' || e.key==='PageDown'){ e.preventDefault(); pvStep(1); }
  else if(e.key==='ArrowUp' || e.key==='PageUp'){ e.preventDefault(); pvStep(-1); }
  else if(e.key===' '){ e.preventDefault(); v.paused ? v.play() : v.pause(); }
  else if(e.key==='f' || e.key==='F'){ $('#pvFs').click(); }
  else if(e.key==='m' || e.key==='M'){ v.muted = !v.muted; }
  else if(e.key==='ArrowLeft' && pv.cur && kindOf(pv.cur)!=='live'){ v.currentTime = Math.max(0, v.currentTime-10); }
  else if(e.key==='ArrowRight' && pv.cur && kindOf(pv.cur)!=='live'){ v.currentTime += 10; }
  else if(/^[1-9]$/.test(e.key)){ const items = pv.list.map((x,i)=>[x,i]).filter(([x])=>!x.h); const t = items[+e.key-1]; if(t) onItemClick(t[1]); }
});

$('#sort').onchange = () => { render(); saveNow(); };
$('#q').oninput = scheduleRender;
$('#stats').onclick = e => { const s = e.target.closest('.stat'); if(s){ filter = s.dataset.f; computeDup(); dropHiddenSel(); render(); } };
['#deep','#countch','#noport'].forEach(s => { const el = $(s); if(el) el.addEventListener('change', render); });

(async function init(){
  await loadSettings();
  await waitUnlock();
  await restoreSession();
  if(UI.compact){ document.body.classList.add('compact'); $('#btnCompact').textContent = '⬍ إظهار خانة الإدخال'; }
  render(); fitTable();
  checkUpdate();
})();

</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "MoIPTVChecker/" + VERSION

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        b = body if isinstance(body, bytes) else body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(b)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(b)

    @staticmethod
    def _tok_ok(q):
        return secrets.compare_digest(str(q.get('t') or ''), TOKEN)

    def do_GET(self):
        _touch()
        sp = urllib.parse.urlsplit(self.path)
        p = sp.path
        q = _query(sp.query)
        if p in ('/', '/index.html'):
            page = (HTML.replace('__VER__', VERSION).replace('__PROXYJSON__', json.dumps(_PROXY.get('url', '')))
                    .replace("__TOKVAL__", TOKEN))
            self._send(200, page, 'text/html; charset=utf-8')
        elif p.startswith('/lib/'):
            data = get_lib(p[5:])
            if data is None:
                return self._send(404, 'missing', 'text/plain; charset=utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/javascript; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'max-age=86400')
            self.end_headers()
            self.wfile.write(data)
        elif p in ('/stream', '/relay', '/transcode'):
            if not self._tok_ok(q):
                return self._send(403, 'forbidden', 'text/plain; charset=utf-8')
            srv = _REG.get(q.get('s') or '')
            _TL.ua = (srv or {}).get('ua', '')
            if not srv:
                return self._send(400, 'unknown server', 'text/plain; charset=utf-8')
            try:
                if p == '/transcode':
                    self._transcode(srv, q)
                else:
                    self._serve(srv, self._upstream_url(srv, q), q)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:
                log_event('stream', f'{p}: {e}')
                try:
                    self._send(502, str(e)[:200], 'text/plain; charset=utf-8')
                except Exception:
                    pass
        else:
            self._send(404, 'not found', 'text/plain; charset=utf-8')

    @staticmethod
    def _upstream_url(srv, q):
        if q.get('cmd') and srv['type'] == 'stalker':
            return stalker_link(srv['host'], srv['mac'], q['cmd'], srv['proxy'])
        if q.get('u'):
            return q['u']
        seg = {'live': 'live', 'vod': 'movie', 'movie': 'movie', 'series': 'series'}.get(q.get('kind') or 'live', 'live')
        ext = (q.get('ext') or 'ts').lstrip('.')
        sid = q.get('id') or ''
        return (f"{srv['host']}/{seg}/{urllib.parse.quote(srv['username'])}/"
                f"{urllib.parse.quote(srv['password'])}/{sid}.{ext}")

    def _fail_stream(self, code, url):
        log_event('stream', f'{code} {url}')
        try:
            self.send_response(code)
            self.send_header('Content-Length', '0')
            self.end_headers()
        except Exception:
            pass

    def _serve(self, srv, url, q):
        """يمرّر البث من السيرفر إلى المشغّل (مع البروكسي الخاص بالسيرفر) ويعيد كتابة قوائم HLS."""
        if q.get('probe'):
            return self._send(200, json.dumps(probe_upstream(url, srv), ensure_ascii=False),
                              'application/json; charset=utf-8')
        rng, sid = self.headers.get('Range'), q.get('s')
        key, kept, up, err = (sid, url), {}, None, None
        if q.get('hs') or '.m3u8' in url:
            kept = _hls_get(key)
            if kept.get('final') and kept['final'] != url:     # أكمل على رابط الجلسة نفسه بدل طلب جلسة جديدة كل مرة
                up, err = open_upstream(kept['final'], srv, rng, timeout=10, ua_only=kept.get('ua'))
        if up is None:
            up, err = open_upstream(url, srv, rng)
        for w in ((0.4, 1.2) if q.get('hs') else (1, 2, 3) if q.get('rs') and _retryable(err) else (1.5,) if q.get('live') and _retryable(err) else ()) if up is None and not kept else ():
            if not _nap(self.connection, w):
                return
            up, err = open_upstream(url, srv, rng, timeout=10)
            if up is not None:
                break
        if up is None:
            if kept.get('text') and time.time() - kept.get('ok', 0) < 75:      # القائمة تعذّرت لحظياً: أعد آخر نسخة
                return self._send(200, kept['text'], 'application/vnd.apple.mpegurl')
            return self._fail_stream(err.code if isinstance(err, urllib.error.HTTPError) else 502, url)
        _touch()
        try:
            final = up.geturl()
            ctype = up.headers.get('Content-Type') or ''
            path = urllib.parse.urlsplit(final).path.lower()
            if 'mpegurl' in ctype.lower() or path.endswith(('.m3u8', '.m3u')):
                body = up.read(30_000_000).decode('utf-8', 'replace')
                if body.lstrip().startswith('#EXTM3U'):
                    text = rewrite_hls(body.lstrip(), final,
                                       lambda u: f"/relay?t={TOKEN}&s={sid}&hs=1&u={urllib.parse.quote(u, safe='')}")
                    if '#EXTINF' in text and '#EXT-X-ENDLIST' not in text and len(text) < 500_000:
                        _hls_put(key, final=final, text=text, ok=time.time(), at=time.time(),
                                 ua=getattr(up, 'mo_ua', None))
                    return self._send(200, text, 'application/vnd.apple.mpegurl')
                return self._send(200, body, ctype or 'text/plain; charset=utf-8')
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            live, status = bool(q.get('live')), getattr(up, 'status', 200) or 200
            self.send_response(status)
            for h in ('Content-Type',) if live else ('Content-Type', 'Content-Length', 'Content-Range', 'Accept-Ranges'):
                v = up.headers.get(h)
                if v:
                    self.send_header(h, v)
            if not up.headers.get('Content-Type'):
                self.send_header('Content-Type', 'video/mp2t' if path.endswith('.ts') else 'application/octet-stream')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()

            def url_of():
                return self._upstream_url(srv, q)
            if live:
                return pump_live(up, url_of, srv, self.connection, self.wfile.write)
            ln = up.headers.get('Content-Length') or ''
            m = re.match(r'bytes (\d+)-(\d+)', up.headers.get('Content-Range') or '')
            if ln.isdigit() and int(ln) and not up.headers.get('Content-Encoding') and (status == 200 or m):
                a = int(m.group(1)) if m else 0
                return pump_file(up, url_of, srv, self.connection, self.wfile.write, a, a + int(ln))
            rd = getattr(up, 'read1', None) or up.read     # read1: يرسل ما وصل فوراً بدل انتظار امتلاء الكتلة
            while True:
                chunk = rd(131072)
                if not chunk:
                    break
                self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as e:
            log_event('stream', f'تعطّل البث: {e}')
        finally:
            try:
                up.close()
            except Exception:
                pass

    def _transcode(self, srv, q):
        """يحاول بكرت الشاشة إن كان مدعوماً، ثم بالمعالج إن فشل قبل أول بايت."""
        enc = gpu_encoder() if (q.get('mode') or 'full') != 'audio' and get_settings().get('gpu', True) else ''
        if enc and self._transcode1(srv, q, enc) is False:
            log_event('ffmpeg', f'تعذّر {enc} لهذا البث — استخدام المعالج')
            enc = ''
        if not enc:
            self._transcode1(srv, q, '')

    def _transcode1(self, srv, q, enc):
        """تحويل لحظي عبر ffmpeg للترميزات التي لا يدعمها المتصفح (HEVC / AC3 ...)."""
        ff = find_ffmpeg()
        if not ff:
            return self._send(501, 'ffmpeg not found', 'text/plain; charset=utf-8')
        src = q.get('src') or ''
        if not (src.startswith('/stream?') or src.startswith('/relay?')):
            return self._send(400, 'bad src', 'text/plain; charset=utf-8')
        port = self.server.server_address[1]
        inp = f'http://127.0.0.1:{port}{src}'
        mode = q.get('mode') or 'full'
        fmt = q.get('fmt') or 'ts'
        args = [ff, '-hide_banner', '-loglevel', 'error', '-nostdin', '-fflags', '+genpts+discardcorrupt']
        try:
            ss = max(0.0, float(q.get('ss') or 0))
        except ValueError:
            ss = 0.0
        if ss and fmt == 'mp4':                            # استكمال فيلم مُحوَّل من موضعه
            args += ['-ss', f'{ss:.2f}']
        args += ['-i', inp, '-map', '0:v:0?', '-map', '0:a:0?']
        if mode == 'audio':
            args += ['-c:v', 'copy']
        else:
            args += _GPU_ARGS.get(enc) or ['-c:v', 'libx264', '-preset', 'veryfast', '-tune', 'zerolatency', '-pix_fmt', 'yuv420p']
            args += ['-vf', "scale=-2:'min(720,ih)'" + (',format=yuv420p' if enc else '')]
        args += ['-c:a', 'aac', '-b:a', '128k', '-ac', '2']
        if fmt == 'mp4':
            args += ['-f', 'mp4', '-movflags', 'frag_keyframe+empty_moov+default_base_moof', 'pipe:1']
            ctype = 'video/mp4'
        else:
            args += ['-f', 'mpegts', '-muxdelay', '0', 'pipe:1']
            ctype = 'video/mp2t'
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        log_event('ffmpeg', f'بدء التحويل ({mode}/{fmt}{"/" + enc if enc else ""})')
        try:
            rd = getattr(proc.stdout, 'read1', None) or proc.stdout.read
            first = b''
            if enc:
                first = rd(65536)
                if not first:
                    return False
            self.send_response(200)
            self.send_header('Content-Type', ctype)
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            if first:
                self.wfile.write(first)
            while True:
                chunk = rd(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
            try:
                proc.stdout.close()
            except Exception:
                pass

    def do_POST(self):
        raw = self.path
        path, _, qs = raw.partition('?')
        self.path = path
        # حماية: يقبل الطلبات من واجهة الأداة فقط (ترويسة خاصة أو رمز الجلسة)
        if self.headers.get('X-IPTV-Checker') != '1' and not self._tok_ok(_query(qs)):
            return self._send(403, 'forbidden', 'text/plain; charset=utf-8')
        try:
            n = int(self.headers.get('Content-Length') or 0)
            data = json.loads(self.rfile.read(n) or b'{}')
        except ValueError:
            return self._send(400, 'bad json', 'text/plain; charset=utf-8')
        if not isinstance(data, dict):
            data = {}
        _TL.ua = str(data.get('ua') or '').strip()[:300]
        if path == '/api/bye':                          # النافذة أُغلقت
            _ALIVE['bye'] = time.time()
            return self._send(200, '{}', 'application/json; charset=utf-8')
        if self.headers.get('X-IPTV-Checker') == '1':  # الإرسال عند الإغلاق (beacon) لا يُعدّ نشاطاً
            _touch()
        if path == '/api/focus':                         # فتح البرنامج مرة ثانية: أظهر النافذة الحالية بدل نسخة جديدة
            w = _WEBWIN.get('win')
            if w is not None:
                for fn in ('restore', 'show'):
                    try:
                        getattr(w, fn)()
                    except Exception:
                        pass
                return self._send(200, '{"ok":true,"app":"' + APP_ID + '","shown":true}', 'application/json; charset=utf-8')
            return self._send(200, '{"ok":true,"app":"' + APP_ID + '","shown":false}', 'application/json; charset=utf-8')
        if path == '/api/ping':
            return self._send(200, '{"ok":true}', 'application/json; charset=utf-8')
        if path == '/api/lock':
            op, pin = str(data.get('op') or ''), str(data.get('pin') or '')
            if op == 'enable':
                r = {'ok': False, 'error': 'مقفل'} if is_locked() else lock_enable(pin)
            elif op == 'open':
                r = lock_open(pin)
            elif op == 'disable':
                r = lock_disable(pin)
            elif op == 'now' and os.path.exists(_LOCK_PATH):
                lock_now()
                r = {'ok': True}
            elif op == 'reset' and data.get('confirm') == 'RESET':
                r = lock_reset()
            else:
                r = {'ok': True}
            r.update(enabled=os.path.exists(_LOCK_PATH), locked=is_locked())
            return self._send(200, json.dumps(r, ensure_ascii=False), 'application/json; charset=utf-8')
        if is_locked() and path not in ('/api/log', '/api/settings', '/api/update_check', '/api/update_apply', '/api/update_status'):
            return self._send(423, '{"locked":true}', 'application/json; charset=utf-8')
        try:
            try:
                op_ = _opener_for(str(data.get('proxy') or ''))
            except Exception as e:
                if path != '/api/check':
                    raise
                out = _blank_result(message=str(e)[:200])
                for k in ('host', 'username', 'password', 'm3u', 'type'):      # لا تمسح بيانات السيرفر في الواجهة
                    out.pop(k, None)
                return self._send(200, json.dumps(out, ensure_ascii=False), 'application/json; charset=utf-8')
            out = self._route(path, data, op_)
        except KeyError:
            return self._send(400, 'missing fields', 'text/plain; charset=utf-8')
        except Exception as e:
            log_event('error', f'{path}: {e}')
            out = {'error': str(e)[:200]}
        if out is None:
            return
        self._send(200, json.dumps(out, ensure_ascii=False), 'application/json; charset=utf-8')

    def _route(self, path, data, op_):
        sget = lambda k, d='': str(data.get(k, d))
        if path == '/api/extract':
            return {'accounts': extract(data.get('text', ''))}
        if path == '/api/import_xlsx':
            try:
                return {'accounts': parse_xlsx(base64.b64decode(data.get('xlsx_b64', '') or ''))}
            except Exception as e:
                self._send(400, 'xlsx parse error: ' + str(e)[:120], 'text/plain; charset=utf-8')
                return None
        if path == '/api/reg':
            return {'s': reg_server(data)}
        if path == '/api/content':
            k = 'content|' + hist_key('xtream', data) + '|' + _cur_ua()
            return cached_list(k, lambda: get_content(sget('host'), sget('username'), sget('password'), opener=op_),
                               bool(data.get('force')), lambda r: bool((r.get('live') or {}).get('items')))
        if path == '/api/streams':
            kind = sget('kind', 'live')
            k = 'streams|' + kind + '|' + hist_key('xtream', data) + '|' + _cur_ua()
            return cached_list(k, lambda: get_streams(sget('host'), sget('username'), sget('password'), kind, opener=op_),
                               bool(data.get('force')), lambda r: bool(r.get('items')))
        if path == '/api/series':
            return get_series_info(sget('host'), sget('username'), sget('password'), data.get('series_id'), opener=op_)
        if path == '/api/vod_resolve':
            kind = 'series' if data.get('kind') == 'series' else 'vod'
            info = get_vod_info(sget('host'), sget('username'), sget('password'), data.get('vod_id'), opener=op_) \
                if kind == 'vod' else {}
            exts = [info.get('ext'), data.get('ext')] + ['mkv', 'mp4', 'avi', 'm4v', 'mov', 'ts', 'flv', 'wmv']
            with _dom_sem(sget('host')):
                return vod_resolve(data, data.get('vod_id'), exts, kind=kind)
        if path == '/api/vodinfo':
            return get_vod_info(sget('host'), sget('username'), sget('password'), data.get('vod_id'), opener=op_)
        if path == '/api/epg':
            return get_epg(sget('host'), sget('username'), sget('password'), data.get('stream_id'), opener=op_)
        if path == '/api/stalker':
            k = 'stalker|' + hist_key('stalker', data) + '|' + _cur_ua()
            return cached_list(k, lambda: stalker_channels(sget('portal'), sget('mac'), sget('proxy')),
                               bool(data.get('force')), lambda r: bool(r.get('items')))
        if path == '/api/stalker_link':
            try:
                return {'url': stalker_link(sget('portal'), sget('mac'), sget('cmd'), sget('proxy'))}
            except Exception as e:
                return {'url': '', 'error': str(e)[:160]}
        if path == '/api/deep':
            res = deep_check(sget('host'), sget('username'), sget('password'),
                             timeout=max(5, min(60, int(data.get('timeout') or DEFAULT_TIMEOUT))), proxy=sget('proxy'),
                             prefer=str(get_settings().get('test_channels') or '')[:500])
            log_event('deep', f"{res.get('quality')} {sget('host')} ({res.get('ok')}/{res.get('total')})")
            return res
        if path == '/api/details':
            return get_details(sget('host'), sget('username'), sget('password'), proxy=sget('proxy'))
        if path == '/api/caps':
            return get_caps()
        if path == '/api/settings':
            return {'settings': set_settings(data.get('data')) if data.get('op') == 'set' else get_settings(),
                    'caps': get_caps()}
        if path == '/api/notify':
            return {'ok': notify(sget('title') or 'Mo IPTV Checker', sget('body'))}
        if path == '/api/log':
            if data.get('op') == 'clear':
                _LOG.clear()
            if data.get('op') == 'add':                      # أحداث المشغّل من الواجهة (للتشخيص)
                log_event('player', str(data.get('msg') or '')[:300])
                return {'ok': True}
            return {'items': list(_LOG)}
        if path == '/api/update_check':
            if data.get('force'):
                return update_check()
            return update_check() if get_settings().get('updates', True) else {'newer': False}
        if path == '/api/update_apply':
            return update_apply()
        if path == '/api/update_status':
            return dict(_UPD)
        if path == '/api/session':
            with _SESS_LOCK:
                try:
                    cur = _read_secret(_SESSION_PATH)
                except Exception:
                    cur = None
                cur_rev = int((cur or {}).get('rev') or 0)
                op = data.get('op')
                if op == 'backups':
                    return {'items': _sess_backups()}
                if op == 'restore':
                    name = os.path.basename(str(data.get('name') or ''))
                    try:
                        return {'data': _read_secret(os.path.join(_SESS_BAK_DIR, name))}
                    except Exception:
                        return {'data': None}
                if op == 'save':
                    d = data.get('data') or {}
                    base, cid = data.get('rev'), str(data.get('cid') or '')
                    # تعارض فقط إن كانت نافذة أخرى هي التي حفظت آخر مرة (حفظات النافذة نفسها تُقبل دائماً)
                    if base is not None and int(base) < cur_rev and cid != str((cur or {}).get('cid') or ''):
                        return {'ok': False, 'conflict': True, 'rev': cur_rev}
                    _sess_backup(cur, d)
                    d['rev'] = cur_rev + 1
                    d['cid'] = cid
                    d['saved_at'] = int(time.time())
                    return {'ok': _write_secret(_SESSION_PATH, d), 'rev': d['rev']}
                return {'data': cur, 'rev': cur_rev}
        if path == '/api/codec':
            src = sget('src')
            if not (src.startswith('/stream?') or src.startswith('/relay?')):
                return {'ok': False, 'reason': 'bad src'}
            return probe_codec(f'http://127.0.0.1:{self.server.server_address[1]}{src}')
        if path == '/api/proxy':
            url = sget('url').strip()
            try:
                apply_proxy(url)
                ip = test_proxy() if url else None
                save_cfg({'proxy': url})
                return {'ok': True, 'ip': ip, 'proxy': url}
            except Exception as e:
                return {'ok': False, 'reason': str(e)[:200]}
        if path == '/api/find_proxy':
            return find_working_proxy(sget('country', 'us'), apply=False)
        if path == '/api/find_proxies':
            try:
                n = max(1, min(10, int(data.get('count', 5))))
            except (TypeError, ValueError):
                n = 5
            return find_proxies(sget('country', 'us'), count=n)
        if path == '/api/autoproxy':
            return find_working_proxy(sget('country', 'any'))
        if path == '/api/export':
            try:
                blob = build_xlsx(data.get('rows') or [])
            except Exception as e:
                self._send(500, 'export error: ' + str(e)[:120], 'text/plain; charset=utf-8')
                return None
            self.send_response(200)
            self.send_header('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
            self.send_header('Content-Disposition', 'attachment; filename="iptv_results.xlsx"')
            self.send_header('Content-Length', str(len(blob)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            try:
                self.wfile.write(blob)
            except Exception:
                pass
            return None
        if path == '/api/open':
            src = sget('path')
            if not (src.startswith('/stream?') or src.startswith('/relay?')):
                self._send(400, 'bad path', 'text/plain; charset=utf-8')
                return None
            st = get_settings()
            direct = sget('direct')
            url = direct if (direct and st.get('ext_direct')) else f'http://127.0.0.1:{self.server.server_address[1]}{src}'
            try:
                return {'ok': True, 'via': launch_external(url, st.get('ext_player', 'auto'), st.get('ext_player_path', ''))}
            except Exception as e:
                return {'ok': False, 'reason': str(e)[:160]}
        if path == '/api/ua_detect':
            typ = data.get('type') or 'xtream'
            hk = data.get('portal') if typ == 'stalker' else (data.get('url') if typ == 'm3u' else data.get('host'))
            with _dom_sem(hk):
                return ua_detect(data, max(4, min(30, int(data.get('timeout') or 10))), data.get('stream', True) is not False)
        if path == '/api/adult':
            typ = data.get('type') or 'xtream'
            hk = data.get('portal') if typ == 'stalker' else (data.get('url') if typ == 'm3u' else data.get('host'))
            with _dom_sem(hk):
                return adult_scan(data, max(5, min(120, int(data.get('timeout') or 20))))
        if path == '/api/qr':
            try:
                return {'ok': True, 'rows': [''.join(map(str, r)) for r in qr_matrix(sget('text')[:1200])]}
            except ValueError as e:
                return {'ok': False, 'error': str(e)}
        if path == '/api/chankeys':                      # مفتاح القناة وجودتها، لدمج «FHD» و«HD» من القناة نفسها
            cs = data.get('cats') or []
            return {'keys': [list(chan_key(str(x)[:200], cs[i] if i < len(cs) else '')) for i, x in enumerate((data.get('names') or [])[:5000])]}
        if path in ('/api/mychan', '/api/chnear'):
            typ = data.get('type') or 'xtream'
            hk = data.get('portal') if typ == 'stalker' else (data.get('url') if typ == 'm3u' else data.get('host'))
            names = [str(x)[:200] for x in (data.get('names') or [])][:3000]
            with _dom_sem(hk):
                try:
                    if path == '/api/chnear':
                        return {'near': near_channels(data, data.get('have') or [], sget('text')[:200])}
                    return {'found': find_channels(data, names, max(5, min(90, int(data.get('timeout') or 25))), bool(data.get('force')), data.get('alts'), data.get('keys'))}
                except Exception as e:
                    return {'error': (str(e) if isinstance(e, RuntimeError) else _net_reason(e))[:150]}
        if path == '/api/chsearch':
            typ = data.get('type') or 'xtream'
            hk = data.get('portal') if typ == 'stalker' else (data.get('url') if typ == 'm3u' else data.get('host'))
            terms = data.get('terms') or []
            if isinstance(terms, str):
                terms = re.split(r'[,،;\n]+', terms)
            with _dom_sem(hk):
                return channel_search(data, terms, bool(data.get('verify')),
                                      max(5, min(120, int(data.get('timeout') or 25))), bool(data.get('force')),
                                      data.get('kinds') or ['live'])
        if path == '/api/check':
            t = max(3, min(120, int(data.get('timeout') or DEFAULT_TIMEOUT)))
            proxy = sget('proxy')
            typ = sget('type', 'xtream')
            hk = data.get('portal') if typ == 'stalker' else (data.get('url') if typ == 'm3u' else data.get('host'))
            with _dom_sem(hk):
                if typ == 'stalker':
                    out = check_stalker(sget('portal'), sget('mac'), timeout=t, proxy=proxy)
                elif typ == 'm3u':
                    out = check_m3u(sget('url'), timeout=t, proxy=proxy)
                else:
                    out = check(sget('host'), sget('username'), sget('password'), timeout=t,
                                count_channels=bool(data.get('count')), proxy=proxy)
            if not (data.get('trial') and out.get('state') not in ('active', 'active_m3u', 'expired')):   # محاولة أولى قبل البروكسي
                prev, hist = hist_record(hist_key(typ, data), out)
                out['prev'], out['hist'] = prev, hist
                out['rel'] = stability(_hist_all(hist_key(typ, data)))
            log_event('check', f"{typ} {out.get('state')} {hk} {data.get('username', '')} {out.get('message', '')}")
            return out
        self._send(404, 'not found', 'text/plain; charset=utf-8')
        return None


def run_cli(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        accs = extract(f.read())
    print(f"Found {len(accs)} account(s)\n")
    with ThreadPoolExecutor(10) as ex:
        for r in ex.map(lambda a: check(a['host'], a['username'], a['password']), accs):
            exp = r['exp_date'] or ('unlimited' if r['unlimited'] else '-')
            cons = f"{r['active_cons']}/{r['max_cons']}" if r['max_cons'] is not None else '-'
            days = 'inf' if r['unlimited'] else ('-' if r['days_left'] is None else r['days_left'])
            print(f"{r['state']:<11} {r['host']:<38} {r['username']:<18} exp={exp:<17} days={days!s:<6} cons={cons}")


APP_ID = 'mo-iptv-checker'
PORTS = range(8865, 8900)                                # نطاق خاص بنا: 8765 تستخدمه برامج أخرى مثل MO Downloader


class _Server(ThreadingHTTPServer):
    """ويندوز يسمح لبرنامجين بحجز المنفذ نفسه مع SO_REUSEADDR فيرد أحدهما مكان الآخر — نحجزه لنا وحدنا."""
    if sys.platform.startswith('win'):
        allow_reuse_address = False

        def server_bind(self):
            self.socket.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_EXCLUSIVEADDRUSE', -5), 1)
            super().server_bind()


def main():
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass
    try:
        pxy = load_cfg().get('proxy', '')
        if pxy:
            apply_proxy(pxy)
    except Exception:
        pass
    if '--selftest' in sys.argv:                         # يستخدمه البناء الآلي: هل النسخة المبنية تتحقق من الشهادات؟
        try:
            _fetch_text('https://github.com/robots.txt', _secure_opener(), timeout=20, limit=100_000)
        except Exception as e:
            print('selftest FAILED:', e)
            sys.exit(1)
        print('selftest notify:', notify('Mo IPTV Checker', 'selftest'))      # للعلم فقط
        inf = {'kdf': 'scrypt' if hasattr(hashlib, 'scrypt') else 'pbkdf2', 'salt': 'c2FsdHNhbHRzYWx0c2FsdA=='}
        k = _derive('1234', inf)
        if unseal(seal({'a': 'ب'}, k), k) != {'a': 'ب'}:
            sys.exit('selftest FAILED: lock')
        print('selftest lock:', inf['kdf'], '| ffmpeg:', bool(find_ffmpeg()), '| gpu:', gpu_encoder() or '-')
        print('selftest OK', VERSION)
        return
    args = [a for a in sys.argv[1:] if not a.startswith('-')]
    if args:
        return run_cli(args[0])
    # نسخة واحدة فقط: إن كان البرنامج يعمل أصلاً، أظهر نافذته (أو افتح نافذة له) بدل تشغيل خادم ثانٍ
    if '--new-instance' not in sys.argv and _focus_existing():
        return
    threading.Thread(target=_hist_saver, daemon=True).start()
    srv = None
    for port in PORTS:
        try:
            srv = _Server(('127.0.0.1', port), Handler)
            break
        except OSError:
            continue
    if srv is None:
        print("Could not find a free port.")
        return
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print("=" * 52)
    print(f"  Mo IPTV Checker v{VERSION} is running")
    print(f"  Open: {url}")
    print("  Keep this window open. Press Ctrl+C to stop.")
    print("=" * 52)

    # شغّل الخادم في خيط خلفي ليبقى واجهة المستخدم مسيطرة
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    if '--no-browser' in sys.argv:                      # وضع بلا واجهة
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return

    # وضع المتصفح: افتح في المتصفح الافتراضي مباشرة (--browser)
    force_browser = '--browser' in sys.argv or '-b' in sys.argv
    # نافذة أصلية بوضع «التطبيق» من كروم/إيدج (محرك Chromium) — إغلاقها يُنهي البرنامج
    # محرك النافذة من الإعدادات: auto / webview (سفاري المستقلة) / chrome / browser
    try:
        eng = str(get_settings().get('window_engine') or 'auto')
    except Exception:
        eng = 'auto'
    if force_browser:
        eng = 'browser'
    order = {'webview': ['webview', 'chrome'], 'chrome': ['chrome', 'webview'], 'browser': [],
             'auto': ['webview', 'chrome']}.get(eng, ['webview', 'chrome'])
    for e in order:
        if e == 'webview' and os.environ.get('MOIPTV_NO_WEBVIEW') != '1' and _open_webview(url):
            return
        if e == 'chrome' and _open_chrome_app(url):
            return

    # المتصفح الافتراضي (الوضع العادي أو كبديل احتياطي)
    threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        _wait_for_ui(url, first_wait=120, idle=300)
    except KeyboardInterrupt:
        print("\nStopped.")


def _find_chromium():
    """يبحث عن متصفح مبني على Chromium: كروم ثم إيدج ثم Brave ثم Chromium."""
    import shutil
    cands = []
    if sys.platform == 'darwin':
        cands = ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
                 '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
                 '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
                 '/Applications/Chromium.app/Contents/MacOS/Chromium']
    elif sys.platform.startswith('win'):
        pf = os.environ.get('ProgramFiles', r'C:\Program Files')
        pf86 = os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')
        la = os.environ.get('LOCALAPPDATA', '')
        cands = [pf + r'\Google\Chrome\Application\chrome.exe',
                 pf86 + r'\Google\Chrome\Application\chrome.exe',
                 (la + r'\Google\Chrome\Application\chrome.exe') if la else '',
                 pf + r'\Microsoft\Edge\Application\msedge.exe',
                 pf86 + r'\Microsoft\Edge\Application\msedge.exe',
                 pf + r'\BraveSoftware\Brave-Browser\Application\brave.exe']
    else:
        for n in ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser',
                  'brave-browser', 'microsoft-edge'):
            p = shutil.which(n)
            if p:
                cands.append(p)
    for c in cands:
        if c and os.path.exists(c):
            return c
    for n in ('google-chrome', 'chromium', 'chrome', 'msedge', 'brave'):
        p = shutil.which(n)
        if p:
            return p
    return None


_ALIVE = {'seen': 0.0, 'bye': 0.0}
_SESS_LOCK = threading.Lock()
_SESS_BAK_DIR = os.path.join(_DATA_DIR, 'sessions')
_SESS_BAK_KEEP = 10


def _sess_backups():
    try:
        ext = '.json.lock' if os.path.exists(_LOCK_PATH) else '.json'
        names = sorted((n[:-5] if n.endswith('.lock') else n for n in os.listdir(_SESS_BAK_DIR) if n.startswith('session-') and n.endswith(ext)), reverse=True)
    except Exception:
        return []
    out = []
    for n in names:
        try:
            d = _read_secret(os.path.join(_SESS_BAK_DIR, n))
            out.append({'name': n, 'time': int(d.get('saved_at') or 0),
                        'rows': len(d.get('rows') or [])})
        except Exception:
            pass
    return out


def _sess_backup(old, new):
    """نسخة من الجلسة السابقة قبل استبدالها: كل 10 دقائق، أو فوراً إذا نقص عدد السيرفرات (حذف أو مسح)."""
    if not old or not (old.get('rows') or []):
        return
    try:
        os.makedirs(_SESS_BAK_DIR, exist_ok=True)
        items = _sess_backups()
        last_t = items[0]['time'] if items else 0
        shrink = len(new.get('rows') or []) < len(old.get('rows') or [])
        if not shrink and time.time() - last_t < 600:
            return
        if items and items[0]['rows'] == len(old.get('rows') or []) and items[0]['time'] == int(old.get('saved_at') or 0):
            return                                          # نفس النسخة محفوظة مسبقاً
        name = 'session-' + time.strftime('%Y%m%d-%H%M%S', time.localtime(old.get('saved_at') or time.time())) + '.json'
        _write_secret(os.path.join(_SESS_BAK_DIR, name), old)
        for it in _sess_backups()[_SESS_BAK_KEEP:]:
            try:
                os.remove(os.path.join(_SESS_BAK_DIR, it['name']) + ('.lock' if os.path.exists(_LOCK_PATH) else ''))
            except Exception:
                pass
    except Exception:
        pass
_WEBWIN = {'win': None}


def _touch():
    _ALIVE['seen'] = time.time()


def _wait_for_ui(url, proc=None, first_wait=40, idle=150):
    """يبقي الخادم يعمل طالما الواجهة مفتوحة (نبضة كل 10 ثوانٍ).
    لا نعتمد على انتهاء عملية المتصفح: على ماك يبقى كروم يعمل بعد إغلاق النافذة،
    وإن كان يعمل مسبقاً تنتهي عملية الإطلاق فوراً وتُسلَّم النافذة للنسخة القائمة."""
    start = time.time()
    fallback = False
    while True:
        time.sleep(1)
        now = time.time()
        seen, bye = _ALIVE['seen'], _ALIVE['bye']
        if not seen:
            if now - start > first_wait and not fallback:   # لم تتصل أي نافذة — افتح المتصفح الافتراضي
                fallback = True
                start = now
                try:
                    webbrowser.open(url)
                except Exception:
                    pass
            elif fallback and now - start > first_wait * 3:
                return
            continue
        if bye and now - bye > 8 and _ALIVE['seen'] <= bye:  # أُغلقت النافذة ولم يُعِد أحد التحميل
            return
        if now - seen > idle:
            return


class _WebApi:
    """دوال تستدعيها الواجهة داخل النافذة المستقلة (pywebview)."""
    def __init__(self):
        self.win = None

    def save_file(self, name, b64):
        import base64
        try:
            import webview
            kind = getattr(getattr(webview, 'FileDialog', None), 'SAVE', None) or webview.SAVE_DIALOG
            res = self.win.create_file_dialog(kind, save_filename=name)
        except Exception as e:
            return {'ok': False, 'error': str(e)[:200]}
        if not res:
            return {'ok': False, 'cancel': True}
        path = res if isinstance(res, str) else res[0]
        with open(path, 'wb') as f:
            f.write(base64.b64decode(b64))
        return {'ok': True, 'path': path}

    def open_url(self, url):
        if str(url).startswith(('http://', 'https://')):
            webbrowser.open(url)
        return True

    def fullscreen(self):
        try:
            self.win.toggle_fullscreen()
        except Exception:
            pass
        return True

    def clipboard_get(self):
        """قراءة الحافظة من النظام (النافذة المستقلة لا تسمح للصفحة بقراءتها مباشرة)."""
        try:
            import AppKit
            v = AppKit.NSPasteboard.generalPasteboard().stringForType_(AppKit.NSPasteboardTypeString)
            return str(v or '')
        except Exception:
            pass
        try:
            import subprocess
            return subprocess.run(['pbpaste'], capture_output=True, timeout=5,
                                  env=dict(os.environ, LANG='en_US.UTF-8')).stdout.decode('utf-8', 'replace')
        except Exception:
            return ''

    def clipboard_set(self, text):
        try:
            import AppKit
            pb = AppKit.NSPasteboard.generalPasteboard()
            pb.clearContents()
            pb.setString_forType_(str(text or ''), AppKit.NSPasteboardTypeString)
            return True
        except Exception:
            pass
        try:
            import subprocess
            subprocess.run(['pbcopy'], input=str(text or '').encode('utf-8'), timeout=5,
                           env=dict(os.environ, LANG='en_US.UTF-8'))
            return True
        except Exception:
            return False


def _open_webview(url):
    """نافذة تطبيق مستقلة حقيقية (أيقونة خاصة في شريط المهام/Dock) عبر pywebview إن كانت متوفرة.
    على ماك تستخدم WKWebView المدمج في النظام؛ إغلاق النافذة يُنهي البرنامج."""
    try:
        import webview
    except Exception:
        return False
    try:
        api = _WebApi()
        api.win = webview.create_window(f'Mo IPTV Checker {VERSION}', url, js_api=api,
                                        width=1360, height=880, min_size=(900, 600),
                                        background_color='#0e1318')
        try:
            webview.settings['OPEN_EXTERNAL_LINKS_IN_BROWSER'] = True
        except Exception:
            pass
        _WEBWIN['win'] = api.win

        def _on_closing():                              # احفظ القائمة قبل إغلاق النافذة
            def go():
                try:
                    api.win.evaluate_js('typeof saveSync==="function" ? saveSync() : "none"')
                except Exception:
                    pass
            t = threading.Thread(target=go, daemon=True)
            t.start()
            t.join(2.5)
        try:
            api.win.events.closing += _on_closing
        except Exception:
            pass

        def _mac_titlebar():                            # ماك: شريط عنوان بلون البرنامج وبدون نص
            if sys.platform != 'darwin':
                return
            try:
                from AppKit import NSApp, NSColor
                from PyObjCTools import AppHelper

                def go():
                    for w in NSApp.windows():
                        try:
                            w.setTitlebarAppearsTransparent_(True)
                            w.setTitleVisibility_(1)    # NSWindowTitleHidden
                            w.setBackgroundColor_(NSColor.colorWithSRGBRed_green_blue_alpha_(14/255, 19/255, 24/255, 1.0))
                        except Exception:
                            pass
                AppHelper.callAfter(go)
            except Exception:
                pass
        try:
            api.win.events.shown += _mac_titlebar
        except Exception:
            pass
        webview.start(private_mode=False, storage_path=os.path.join(_DATA_DIR, 'webview'))
        return True
    except Exception as e:
        log_event('error', f'webview: {e}')
        return False


def _focus_existing():
    for port in PORTS[:6]:
        url = f'http://127.0.0.1:{port}/'
        try:
            req = urllib.request.Request(url + 'api/focus', data=b'{}', method='POST',
                                         headers={'X-IPTV-Checker': '1', 'Content-Type': 'application/json'})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=0.6) as r:
                j = json.loads(r.read().decode('utf-8', 'replace') or '{}')
        except Exception:
            continue
        if not isinstance(j, dict) or not j.get('ok') or j.get('app') != APP_ID:   # برنامج آخر على المنفذ
            continue
        print(f'Mo IPTV Checker is already running: {url}')
        if not j.get('shown'):                            # النسخة العاملة تستخدم كروم/المتصفح — افتح نافذة جديدة لها
            chrome = _find_chromium()
            try:
                if chrome:
                    import tempfile
                    import subprocess
                    subprocess.Popen([chrome, f'--app={url}',
                                      f'--user-data-dir={os.path.join(tempfile.gettempdir(), "iptv_checker_profile")}'],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    webbrowser.open(url)
            except Exception:
                webbrowser.open(url)
        return True
    return False


def _win_icons():
    """ويندوز: نافذة كروم/إيدج تأخذ أيقونة الصفحة الصغيرة وتكبّرها فتظهر مشوشة في شريط المهام.
    نضع عليها أيقونة البرنامج الأصلية بالمقاس الدقيق لكثافة الشاشة، ونعيدها إن بدّلها المتصفح."""
    import ctypes
    from ctypes import wintypes as w
    u = ctypes.WinDLL('user32', use_last_error=True)
    src = sys.executable if getattr(sys, 'frozen', False) else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'app.ico')
    if not os.path.isfile(src):
        return
    PROC = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    u.EnumWindows.argtypes = [PROC, w.LPARAM]
    u.GetClassNameW.argtypes = u.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
    u.IsWindowVisible.argtypes = [w.HWND]
    u.SendMessageTimeoutW.argtypes = [w.HWND, w.UINT, ctypes.c_size_t, ctypes.c_ssize_t, w.UINT, w.UINT, ctypes.POINTER(ctypes.c_size_t)]
    u.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    u.PrivateExtractIconsW.argtypes = [w.LPCWSTR, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.POINTER(w.HICON),
                                       ctypes.POINTER(w.UINT), w.UINT, w.UINT]
    try:                                                  # حتى نعرف الكثافة الحقيقية لكل شاشة
        u.SetThreadDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        u.SetThreadDpiAwarenessContext.restype = ctypes.c_void_p
        u.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        pass
    cache = {}

    def icon(px):
        if px not in cache:
            h, i = w.HICON(), w.UINT()
            n = u.PrivateExtractIconsW(src, 0, px, px, ctypes.byref(h), ctypes.byref(i), 1, 0)
            cache[px] = h.value if n == 1 and h.value else None
        return cache[px]

    def size(hwnd, metric):
        try:
            return u.GetSystemMetricsForDpi(metric, u.GetDpiForWindow(w.HWND(hwnd)) or 96)
        except Exception:                                 # ويندوز أقدم من 10
            return u.GetSystemMetrics(metric)

    def send(hwnd, msg, a, b):
        res = ctypes.c_size_t()
        ok = u.SendMessageTimeoutW(hwnd, msg, a, b, 2, 500, ctypes.byref(res))
        return res.value if ok else None

    def each(hwnd, _):
        try:
            b = ctypes.create_unicode_buffer(64)
            u.GetWindowTextW(hwnd, b, 64)
            if b.value != 'Mo IPTV Checker' or not u.IsWindowVisible(hwnd):
                return True
            u.GetClassNameW(hwnd, b, 64)
            if not b.value.startswith('Chrome_WidgetWin'):
                return True
            for kind, metric in ((0, 49), (1, 11)):       # الصغيرة لشريط العنوان، والكبيرة لشريط المهام
                h = icon(size(hwnd, metric))
                if not h:
                    continue
                cur = send(hwnd, 0x7F, kind, 0)           # WM_GETICON
                if cur is not None and (cur & 0xFFFFFFFF) != (h & 0xFFFFFFFF):
                    send(hwnd, 0x80, kind, h)             # WM_SETICON
        except Exception:
            pass
        return True

    cb = PROC(each)
    n = 0
    while True:
        u.EnumWindows(cb, 0)
        n += 1
        time.sleep(0.25 if n < 60 else 2)


def _start_win_icons():
    if sys.platform.startswith('win') and not getattr(_start_win_icons, 'on', False):
        _start_win_icons.on = True

        def run():
            try:
                _win_icons()
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()


def _open_chrome_app(url):
    """يفتح النافذة بوضع التطبيق (--app) ويبقى حتى تُغلق النافذة."""
    chrome = _find_chromium()
    if not chrome:
        return False
    import tempfile
    import subprocess
    profile = os.path.join(tempfile.gettempdir(), 'iptv_checker_profile')
    args = [chrome, f'--app={url}', f'--user-data-dir={profile}',
            '--window-size=1360,880', '--no-first-run', '--no-default-browser-check',
            '--disable-features=Translate']
    try:
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        return False
    _start_win_icons()
    try:
        _wait_for_ui(url, proc)
        return True
    except Exception:
        return False


if __name__ == '__main__':
    main()
