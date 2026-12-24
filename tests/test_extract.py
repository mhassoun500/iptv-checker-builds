"""اختبارات دالة extract() — تُشغَّل في GitHub Actions قبل البناء."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('app', os.path.join(_HERE, '..', 'iptv_checker.py'))
app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(app)


def ex(text):
    r = app.extract(text)
    return r if isinstance(r, list) else r.get('accounts', [])



# ---- صيغ الإصدار 7.9: (الاسم، النص، المتوقع) — بيانات وهمية ----
def X(h='http://a.com:8080', u='user1', p='pass1'):
    return ('x', h, u, p)


FORMATS = [('combo line',"http://a.com:8080\nuser1:pass1\nuser2:pass2",[X(),X(u='user2',p='pass2')]),
('host combo','http://a.com:8080 user1:pass1',[X()]),('pipe','http://a.com:8080|user1|pass1',[X()]),
('csv','http://a.com:8080,user1,pass1,2026-01-01\nhttp://b.com:80,u22,p22',[X(),X('http://b.com:80','u22','p22')]),
('csv quoted','"http://a.com:8080","user1","pass1"',[X()]),('tab','http://a.com:8080\tuser1\tpass1',[X()]),
('three','http://a.com:8080\nuser1\npass1\nhttp://b.com:80\nomar\nahmed\n',[X(),X('http://b.com:80','omar','ahmed')]),
('emoji','🌐 Host ➤ http://a.com:8080\n👤 User ➤ user1\n🔑 Pass ➤ pass1',[X()]),
('UP','http://a.com:8080\nU: user1\nP: pass1',[X()]),('fr','http://a.com:8080\nUtilisateur: user1\nMot de passe: pass1',[X()]),
('fr2',"Serveur: http://a.com:8080\nNom d'utilisateur: user1\nMot de passe : pass1",[X()]),
('es','Servidor: http://a.com:8080\nUsuario: user1\nContraseña: pass1',[X()]),
('spec','http://a.com:8080/get.php?username=user1&password=p%26a%23ss&type=m3u',[X(p='p&a#ss')]),
('comma','Host: http://a.com:8080\nUser: user1\nPass: pa,ss;1',[X(p='pa,ss;1')]),
('comma csv label','Host: http://a.com:8080\nUser: user1, Pass: pass1, Exp: 2026-01-01',[X()]),
('comma date','Host: http://a.com:8080\nUser: user1\nPass: pass1,2026-01-01',[X()]),
('html','http://a.com:8080/get.php?username=user1&amp;password=pass1&amp;type=m3u',[X()]),
('xmltv','http://a.com:8080/xmltv.php?username=user1&password=pass1',[X()]),
('noscheme','a.com:8080/get.php?username=user1&password=pass1&type=m3u',[X()]),
('noscheme sp','a.com:8080 user1 pass1',[X()]),
('json','{"server":"http://a.com:8080","username":"user1","password":"pass1"}',[X()]),
('json arr','[{"host":"a.com","port":8080,"user":"user1","pass":"pass1"},{"x":{"url":"http://b.com:80","username":1234,"password":5678}}]',[X(),X('http://b.com:80','1234','5678')]),
('json broken','{"server":"http://a.com:8080","username":"user1","password":"pass1"},',[X()]),
('mac first','MAC: 00:1A:79:AA:BB:CC\nPortal: http://p.com/c/',[('s','http://p.com/c/','00:1A:79:AA:BB:CC','')]),
('mac multi','http://p.com:80/c/\n00:1A:79:AA:BB:CC\n00:1A:79:AA:BB:DD\n00:1A:79:AA:BB:EE',[('s','http://p.com:80/c/','00:1A:79:AA:BB:'+z,'') for z in('CC','DD','EE')]),
('mac then x','http://p.com:80/c/\n00:1A:79:AA:BB:CC\nHost: http://a.com:8080\nUser: user1\nPass: pass1',[('s','http://p.com:80/c/','00:1A:79:AA:BB:CC',''),X()]),
('exp','Host: http://a.com:8080\nUser: user1\nPass: pass1\nExp: 2026-01-01\nMax connections: 2',[X()]),
('ipv6','http://[2001:db8::1]:8080 user1 pass1',[X('http://[2001:db8::1]:8080')]),
('bad url','http://[abc user1 pass1\nhttp://a.com:8080 user1 pass1',[X()]),
('NEG status','http://a.com:8080\nStatus:Active\nExp:2026-01-01\nTelegram:mychannel',[]),
('NEG words','http://a.com:8080\nwelcome\nto our big channel',[]),
('NEG time','http://a.com:8080\n12:30\n',[]),
('host once many','Host: http://a.com:8080\nUser: user1\nPass: pass1\nUser: user2\nPass: pass2',[X(),X(u='user2',p='pass2')]),
('info block','http://a.com:8080\nuser1:pass1\nStatus:Active\nCreated:unknown\nhttp://b.com:80 u22 p22',[X(),X('http://b.com:80','u22','p22')]),
('host last','User: user1\nPass: pass1\nHost: http://a.com:8080',[X()])]


class TestFormats(unittest.TestCase):
    def test_formats(self):
        for name, text, want in FORMATS:
            with self.subTest(name):
                got = [(a.get('type', 'x')[0], a['host'], a['username'], a['password']) for a in ex(text)]
                self.assertEqual(got, want)


class TestExtract(unittest.TestCase):
    def xt(self, a, host, user, pw):
        self.assertIn(a.get('type', 'xtream'), ('xtream', None, ''))
        self.assertEqual((a['host'], a['username'], a['password']), (host, user, pw))

    def test_single_line(self):
        r = ex('http://a.com:8080 user1 pass1')
        self.assertEqual(len(r), 1); self.xt(r[0], 'http://a.com:8080', 'user1', 'pass1')

    def test_multi_line_english_labels(self):
        r = ex('Host: http://a.com:8080\nUsername: user1\nPassword: pass1')
        self.assertEqual(len(r), 1); self.xt(r[0], 'http://a.com:8080', 'user1', 'pass1')

    def test_arabic_labels(self):
        r = ex('السيرفر: http://a.com:8080\nالمستخدم: user1\nكلمة المرور: pass1')
        self.assertEqual(len(r), 1); self.xt(r[0], 'http://a.com:8080', 'user1', 'pass1')

    def test_get_php_link(self):
        r = ex('http://a.com:8080/get.php?username=user1&password=pass1&type=m3u_plus&output=ts')
        self.assertEqual(len(r), 1); self.xt(r[0], 'http://a.com:8080', 'user1', 'pass1')

    def test_mac_username_with_password_is_xtream(self):
        r = ex('http://mac-user.example.com:80 Username = aa:bb:cc:dd:ee:ff Password = FakePas1')
        self.assertEqual(len(r), 1); self.xt(r[0], 'http://mac-user.example.com:80', 'aa:bb:cc:dd:ee:ff', 'FakePas1')

    def test_numeric_credentials(self):
        r = ex('http://u.numeric.example.com:2052 Username = 1234567890123456 Password = 11aaa2222333')
        self.assertEqual(len(r), 1); self.xt(r[0], 'http://u.numeric.example.com:2052', '1234567890123456', '11aaa2222333')

    def test_mac_without_password_is_stalker(self):
        r = ex('Portal: http://p.com/c/\nMAC: 00:1A:79:AA:BB:CC')
        self.assertEqual(len(r), 1)
        self.assertEqual(r[0]['type'], 'stalker')
        self.assertEqual(r[0]['mac'], '00:1A:79:AA:BB:CC')

    def test_m3u_url(self):
        r = ex('http://x.com/playlist.m3u')
        self.assertEqual(len(r), 1); self.assertEqual(r[0]['type'], 'm3u')

    def test_mixed_list(self):
        r = ex('http://a.com:8080 u1 p1\n\nhttp://b.com/get.php?username=u2&password=p2\nPortal http://p.com/c MAC 00:1A:79:AA:BB:CC')
        self.assertEqual(len(r), 3)
        self.xt(r[0], 'http://a.com:8080', 'u1', 'p1')
        self.xt(r[1], 'http://b.com', 'u2', 'p2')
        self.assertEqual(r[2]['type'], 'stalker')

    def test_hyphenated_host_single_line(self):
        r = ex('http://my-server.com:8080 userx passx\nhttp://srv.example-long-domain.com:8080 userA passB')
        self.assertEqual(len(r), 2)
        self.xt(r[0], 'http://my-server.com:8080', 'userx', 'passx')
        self.xt(r[1], 'http://srv.example-long-domain.com:8080', 'userA', 'passB')

    def test_empty_and_noise(self):
        self.assertEqual(ex(''), [])
        self.assertEqual(ex('مرحبا، لا توجد بيانات هنا'), [])


if __name__ == '__main__':
    unittest.main()
