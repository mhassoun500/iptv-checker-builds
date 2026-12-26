import subprocess,sys,time,os,ctypes,tempfile
from ctypes import wintypes as w
from PIL import ImageGrab
u=ctypes.WinDLL('user32'); u.SetProcessDPIAware(); os.makedirs('shots',exist_ok=True)
PROC=ctypes.WINFUNCTYPE(w.BOOL,w.HWND,w.LPARAM); u.SendMessageW.argtypes=[w.HWND,w.UINT,ctypes.c_size_t,ctypes.c_ssize_t]; u.SendMessageW.restype=ctypes.c_ssize_t
class II(ctypes.Structure): _fields_=[('f',w.BOOL),('x',w.DWORD),('y',w.DWORD),('m',w.HBITMAP),('c',w.HBITMAP)]
class BM(ctypes.Structure): _fields_=[('t',ctypes.c_long),('w',ctypes.c_long),('h',ctypes.c_long),('b',ctypes.c_long),('p',w.WORD),('bp',w.WORD),('bits',ctypes.c_void_p)]
g=ctypes.WinDLL('gdi32'); g.GetObjectW.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p]; u.GetIconInfo.argtypes=[w.HICON,ctypes.POINTER(II)]
def isz(h):
    if not h: return None
    i=II()
    if not u.GetIconInfo(w.HICON(h),ctypes.byref(i)): return 'noinfo'
    b=BM(); g.GetObjectW(i.c or i.m,ctypes.sizeof(b),ctypes.byref(b)); return (b.w,b.h)
def wins():
    out=[]
    def f(h,_):
        b=ctypes.create_unicode_buffer(200); u.GetWindowTextW(h,b,200); c=ctypes.create_unicode_buffer(200); u.GetClassNameW(h,c,200)
        if u.IsWindowVisible(h) and ('IPTV' in b.value or 'MO Downloader' in b.value) and c.value.startswith('Chrome'): out.append((h,b.value,c.value))
        return True
    u.EnumWindows(PROC(f),0); return out
br={'chrome':r'C:\Program Files\Google\Chrome\Application\chrome.exe','edge':r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'}
def shot(n):
    im=ImageGrab.grab(); im.save(f'shots/{n}.png'); print('screen',im.size,flush=True)
def run(name,cmd):
    p=subprocess.Popen(cmd,env=dict(os.environ,MOIPTV_DATA=tempfile.mkdtemp(),TEMP=tempfile.mkdtemp()))
    for _ in range(40):
        time.sleep(1)
        if wins(): break
    time.sleep(9)
    for h,t,c in wins():
        s,b=[u.SendMessageW(h,0x7F,k,0) for k in (0,1)]; print('ICON',name,repr(t),c,'small',isz(s),'big',isz(b),flush=True)
        u.SetForegroundWindow(h)
    time.sleep(1); shot(name)
    for n in ('chrome.exe','msedge.exe','Mo IPTV Checker.exe'): subprocess.run(['taskkill','/F','/T','/IM',n],capture_output=True)
    p.kill(); time.sleep(3)

import threading,http.server
MODE=['']
class F(http.server.BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def out(s,c,b): s.send_response(c); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_GET(s): s.out(200,b'<title>MO Downloader</title><h1>MO Downloader</h1>')
    def do_POST(s): s.rfile.read(int(s.headers.get('Content-Length') or 0)); s.out(*((200,b'{"ok":true}') if MODE[0]=='ok' else (403,b'{"error":"forbidden"}')))
threading.Thread(target=http.server.ThreadingHTTPServer(('127.0.0.1',8765),F).serve_forever,daemon=True).start()
for mode in ('403','ok'):
    MODE[0]=mode
    for v,f in (('v8.5','old_checker'),('v8.6','iptv_checker')):
        run(f'{mode}-{v}',[sys.executable,'-c',f"import sys;sys.path.insert(0,'.');import {f} as m;sys.argv=['x'];m.main()"])
MODE[0]='403'; run('exe-v8.6',[os.path.abspath('dist/Mo IPTV Checker.exe')])
# فتح البرنامج مرتين: يجب ألا يعمل خادم ثان
e=os.path.abspath('dist/Mo IPTV Checker.exe'); a=subprocess.Popen([e]); time.sleep(12); b=subprocess.Popen([e])
try: b.wait(20); print('ICON second launch exited, windows',[x[1] for x in wins()])
except Exception: print('ICON second launch STILL RUNNING')
