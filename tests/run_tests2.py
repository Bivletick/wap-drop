# Тест лимита размера (31 МБ -> 413) + поиск реального MIDlet-jar
import io
import json
import os
import urllib.parse
import urllib.request

BASE = 'http://127.0.0.1:3000'
HERE = os.path.dirname(os.path.abspath(__file__))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


_op = urllib.request.build_opener(NoRedirect)


def http(method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with _op.open(req) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


fails = []


def check(label, cond):
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond:
        fails.append(label)


# 1. Загрузка 31 МБ -> 413
blob = b'\x00' * (31 * 1024 * 1024)
st, _, body = http('PUT', BASE + '/api/upload?name=big.bin', blob,
                   {'Content-Type': 'application/octet-stream'})
check('oversize 31MB -> 413', st == 413)

# 2. Реальный MIDlet-jar: ищем среди коллекций j2me
found = False
for q in ['title:(j2me games collection) AND mediatype:software',
          'title:(midlet) AND mediatype:software',
          'title:(240x320 games) AND mediatype:software']:
    qs = urllib.parse.urlencode({'q': q, 'fl[]': 'identifier', 'rows': '10', 'output': 'json'})
    st, _, body = http('GET', 'https://archive.org/advancedsearch.php?' + qs)
    if st != 200:
        continue
    ids = [it['identifier'] for it in json.loads(body)['response']['docs']]
    for ident in ids:
        st, _, meta = http('GET', 'https://archive.org/metadata/' + ident)
        if st != 200:
            continue
        files = json.loads(meta).get('files', [])
        cand = next((f for f in files if f['name'].lower().endswith('.jar')), None)
        if cand:
            url = 'https://archive.org/download/%s/%s' % (ident, urllib.parse.quote(cand['name']))
            st2, _, jar = http('GET', url)
            if st2 == 200 and jar[:4] == b'PK\x03\x04' and 1000 < len(jar) < 15e6:
                st3, _, body3 = http('POST', BASE + '/api/upload?name=' + os.path.basename(cand['name']),
                                     jar, {'Content-Type': 'application/octet-stream'})
                j3 = json.loads(body3)
                check('real jar upload (%s / %s, %d b)' % (ident, cand['name'], len(jar)),
                      st3 == 200 and j3['ok'])
                print('   hasJad:', j3['hasJad'], '| type:', j3['type'])
                if j3['hasJad']:
                    st4, _, jad4 = http('GET', BASE + '/jad/' + j3['code'])
                    jt = jad4.decode('utf-8', 'replace')
                    check('real jad SHA-1 + URL', 'MIDlet-Jar-SHA-1' in jt and 'MIDlet-Jar-URL: http' in jt)
                    print('   ' + jt.splitlines()[0] + ' | ' + jt.splitlines()[1])
                found = True
                break
    if found:
        break
if not found:
    print('SKIP real jar: не нашли подходящий .jar на archive.org')

print('RESULT:', 'ALL PASS' if not fails else 'FAILURES: %d' % len(fails))
