# Тест: перенаправление короткого кода, лимит, HEAD, zip без MIDlet
import io
import json
import os
import struct
import urllib.request
import zlib

BASE = 'http://127.0.0.1:3000'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


_opener = urllib.request.build_opener(NoRedirect)


def http(method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with _opener.open(req) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def upload(name, blob, method='PUT'):
    st, hd, body = http(method, BASE + '/api/upload?name=' + name, blob,
                        {'Content-Type': 'application/octet-stream'})
    return st, json.loads(body)


fails = []


def check(label, cond):
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond:
        fails.append(label)


jar_code = open(os.path.join(os.path.dirname(__file__), 'code.txt')).read().strip()
mp3_code = open(os.path.join(os.path.dirname(__file__), 'mcode.txt')).read().strip()

# 1. mp3-страница содержит СКАЧАТЬ и не содержит УСТАНОВИТЬ
st, _, body = http('GET', BASE + '/f/' + mp3_code)
t = body.decode('utf-8')
check('mp3 page 200', st == 200)
check('mp3 page has download link', 'СКАЧАТЬ' in t)
check('mp3 page has no JAD link', 'УСТАНОВИТЬ' not in t)

# 2. Короткий код /abc12 -> 302 на /f/
st, hd, _ = http('GET', BASE + '/' + jar_code)
check('short code 302', st == 302)
check('short code location', hd.get('Location') == '/f/' + jar_code)

# 3. HEAD /d/ -> Content-Length без тела
st, hd, body = http('HEAD', BASE + '/d/' + jar_code)
check('HEAD 200 + no body', st == 200 and len(body) == 0)
check('HEAD Content-Length', hd.get('Content-Length') == '3312')

# 4. Zip без MIDlet -> hasJad false
plain = io.BytesIO()
name = b'readme.txt'
data = b'hello'
zc = zlib.crc32(data) & 0xFFFFFFFF
plain.write(struct.pack('<4s5H3I2H', b'PK\x03\x04', 20, 0, 8, 0, 0, zc, len(data) + 5, len(data), len(name), 0))
plain.write(name)
comp = zlib.compressobj(9, zlib.DEFLATED, -15)
plain.write(comp.compress(data) + comp.flush())
cd = plain.tell()
plain.write(struct.pack('<4s6H3I5H2I', b'PK\x01\x02', 20, 20, 0, 8, 0, 0, zc, len(data) + 5, len(data), len(name), 0, 0, 0, 0, 0, 0))
plain.write(name)
cs = plain.tell() - cd
plain.write(struct.pack('<4s4H2IH', b'PK\x05\x06', 0, 0, 1, 1, cs, cd, 0))
st, j = upload('arch.zip', plain.getvalue())
check('plain zip upload ok', st == 200 and j['ok'])
check('plain zip hasJad false', j['hasJad'] is False)

# 5. JAD для не-midlet -> 404
st, _, _ = http('GET', BASE + '/jad/' + j['code'])
check('jad 404 for non-midlet', st == 404)

# 6. Кривой код -> 404
st, _, _ = http('GET', BASE + '/f/!!!')
check('bad code 404', st == 404)

# 7. Реальный .jar из интернета (ищем MIDlet-сборку через API archive.org)
try:
    import urllib.parse
    q = urllib.parse.urlencode({'q': 'title:(opera mini) AND mediatype:software',
                                'fl[]': 'identifier', 'rows': '8', 'output': 'json'})
    st, _, body = http('GET', 'https://archive.org/advancedsearch.php?' + q)
    ids = [it['identifier'] for it in json.loads(body)['response']['docs']]
    real = None
    for ident in ids:
        st, _, meta = http('GET', 'https://archive.org/metadata/' + ident)
        files = json.loads(meta).get('files', [])
        cand = next((f for f in files if f['name'].lower().endswith('.jar')), None)
        if cand:
            real = (ident, cand['name'])
            break
    if real:
        ident, fname = real
        url = 'https://archive.org/download/%s/%s' % (ident, urllib.parse.quote(fname))
        st2, _, jar = http('GET', url)
        if st2 == 200 and jar[:4] == b'PK\x03\x04':
            st3, j3 = upload(fname, jar, 'POST')
            check('real jar upload (%s, %d b)' % (fname, len(jar)), st3 == 200 and j3['ok'])
            check('real jar jad available', j3['hasJad'] is True)
            if j3['hasJad']:
                st4, _, jad4 = http('GET', BASE + '/jad/' + j3['code'])
                check('real jad has SHA-1', 'MIDlet-Jar-SHA-1' in jad4.decode())
                print('   real MIDlet:', jad4.decode().splitlines()[0])
        else:
            print('SKIP real jar: download failed', st2)
    else:
        print('SKIP real jar: no .jar found in', ids[:3])
except Exception as e:
    print('SKIP real jar:', e)

print('RESULT:', 'ALL PASS' if not fails else 'FAILURES: %d' % len(fails))
