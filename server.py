#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WAP Drop — передача файлов на старые телефоны (Nokia 2220s и подобные) через Opera Mini.

Сервер на чистом Python stdlib, без зависимостей. Ключевые решения:
  * Отдача файлов: application/octet-stream + Content-Disposition: attachment
    + точный Content-Length, без chunked/gzip/редиректов — Opera Mini показывает
    диалог «Сохранить файл» и не превращает бинарник в текст.
  * Для .jar дополнительно генерируется .jad (текстовый дескриптор ~1 КБ,
    через OM проходит без искажений) с MIDlet-Jar-URL на прямую ссылку и
    MIDlet-Jar-SHA-1. Установщик телефона (AMS) скачивает jar НАПРЯМУЮ,
    своим HTTP-стеком, МИМО прокси Opera, и проверяет целостность.
  * MIME: jad = text/vnd.sun.j2me.app-descriptor, jar = application/java-archive.

Запуск:  python server.py   (PORT/HOST/MAX_UPLOAD_MB/FILE_TTL_HOURS — через env)
"""

import hashlib
import json
import os
import re
import secrets
import struct
import sys
import threading
import time
import zlib
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote, unquote

# ----------------------------------------------------------------------------
# Конфигурация
# ----------------------------------------------------------------------------
PORT = int(os.environ.get('PORT', '3000'))
HOST = os.environ.get('HOST', '127.0.0.1')
BASE_URL = os.environ.get('BASE_URL', '').rstrip('/')   # публичный адрес (для туннеля)
MAX_UPLOAD = int(os.environ.get('MAX_UPLOAD_MB', '30')) * 1024 * 1024
FILE_TTL_HOURS = float(os.environ.get('FILE_TTL_HOURS', '24'))

ROOT = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(ROOT, 'public')
DATA_DIR = os.path.join(ROOT, 'data')
FILES_DIR = os.path.join(DATA_DIR, 'files')
os.makedirs(FILES_DIR, exist_ok=True)

# Код файла: строчные цифры/буквы без похожих символов (0/o, 1/l/i) — удобно
# набирать Т9 на телефоне.
CODE_ALPHABET = '23456789abcdefghjkmnpqrstuvwxyz'

LOCK = threading.Lock()
INDEX = {}  # code -> meta dict


# ----------------------------------------------------------------------------
# Утилиты
# ----------------------------------------------------------------------------
def http_now():
    return formatdate(usegmt=True)


def esc(s):
    return (s or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def fmt_size(n):
    if n >= 1024 * 1024:
        return '%.1f МБ' % (n / 1048576.0)
    if n >= 1024:
        return '%.1f КБ' % (n / 1024.0)
    return '%d Б' % n


def gen_code(length=5):
    return ''.join(secrets.choice(CODE_ALPHABET) for _ in range(length))


def ascii_name(name):
    """Безопасное ASCII-имя для Content-Disposition и JAD (телефоны 2010 г.
    плохо переваривают не-ASCII и длинные имена)."""
    name = os.path.basename(name or 'file')
    name = name.strip().replace(' ', '_')
    name = re.sub(r'[^A-Za-z0-9._-]', '_', name)
    name = re.sub(r'_+', '_', name).strip('._') or 'file'
    stem, ext = os.path.splitext(name)
    if len(stem) > 27:
        stem = stem[:27]
    if len(ext) > 5:
        ext = ext[:5]
    return stem + (ext or '')


def sniff_and_describe(blob, original_name):
    """Определяем тип файла: заголовок .jar (PK..) проверяем на MIDlet,
    .mp3 — по ID3/кадру MPEG."""
    ext = os.path.splitext(original_name.lower())[1]
    info = {'type': 'bin', 'midlet': None}
    if blob[:4] == b'PK\x03\x04' or ext == '.jar':
        info['type'] = 'jar'
        mf = read_jar_manifest(blob)
        if mf and mf.get('MIDlet-Name'):
            info['midlet'] = mf
    if blob[:3] == b'ID3' or (len(blob) > 2 and blob[0] == 0xFF and (blob[1] & 0xE0) == 0xE0) or ext == '.mp3':
        if info['type'] == 'bin':
            info['type'] = 'mp3'
    return info


# ----------------------------------------------------------------------------
# Минимальный ZIP-ридер: достаём META-INF/MANIFEST.MF из .jar
# ----------------------------------------------------------------------------
def read_jar_manifest(blob):
    try:
        data = blob
        if len(data) < 22:
            return None
        # Ищем EOCD с конца
        eocd = data.rfind(b'PK\x05\x06')
        if eocd < 0:
            return None
        entries = struct.unpack_from('<H', data, eocd + 10)[0]
        cd_size = struct.unpack_from('<I', data, eocd + 12)[0]
        cd_off = struct.unpack_from('<I', data, eocd + 16)[0]
        if cd_off + cd_size > len(data):
            return None
        pos = cd_off
        for _ in range(entries):
            if pos + 46 > len(data) or data[pos:pos + 4] != b'PK\x01\x02':
                break
            method = struct.unpack_from('<H', data, pos + 10)[0]
            csize = struct.unpack_from('<I', data, pos + 20)[0]
            nlen = struct.unpack_from('<H', data, pos + 28)[0]
            elen = struct.unpack_from('<H', data, pos + 30)[0]
            clen = struct.unpack_from('<H', data, pos + 32)[0]
            lho = struct.unpack_from('<I', data, pos + 42)[0]
            name = data[pos + 46:pos + 46 + nlen].decode('utf-8', 'replace')
            pos += 46 + nlen + elen + clen
            if name.lower() != 'meta-inf/manifest.mf':
                continue
            # Локальный заголовок: пропускаем имя+extra, дальше данные
            if lho + 30 > len(data) or data[lho:lho + 4] != b'PK\x03\x04':
                return None
            lnlen = struct.unpack_from('<H', data, lho + 26)[0]
            lelen = struct.unpack_from('<H', data, lho + 28)[0]
            dstart = lho + 30 + lnlen + lelen
            raw = data[dstart:dstart + csize]
            out = zlib.decompress(raw, -15) if method == 8 else raw
            return parse_manifest(out.decode('utf-8', 'replace'))
        return None
    except Exception:
        return None


def parse_manifest(text):
    """MANIFEST.MF: строки до 72 байт, продолжение — с ведущего пробела."""
    attrs, cur = {}, None
    for ln in text.splitlines():
        if not ln:
            cur = None
            continue
        if ln[0] == ' ' and cur is not None:
            attrs[cur] += ln[1:].lstrip()
        else:
            i = ln.find(':')
            if i > 0:
                cur = ln[:i].strip()
                attrs[cur] = ln[i + 1:].lstrip()
    midlets = []
    for k, v in attrs.items():
        m = re.fullmatch(r'MIDlet-(\d+)', k)
        if m:
            parts = v.split(',')
            midlets.append({
                'n': int(m.group(1)),
                'name': parts[0].strip() if parts else '',
                'icon': parts[1].strip() if len(parts) > 1 else '',
                'cls': parts[2].strip() if len(parts) > 2 else '',
            })
    midlets.sort(key=lambda x: x['n'])
    return {
        'MIDlet-Name': attrs.get('MIDlet-Name'),
        'MIDlet-Version': attrs.get('MIDlet-Version'),
        'MIDlet-Vendor': attrs.get('MIDlet-Vendor'),
        'MicroEdition-Profile': attrs.get('MicroEdition-Profile'),
        'MicroEdition-Configuration': attrs.get('MicroEdition-Configuration'),
        'midlets': midlets,
    }


def _ascii_safe(s, fallback):
    """JAD у старых телефонов надёжнее в ASCII; не-ASCII заменяем."""
    try:
        s.encode('ascii')
        return s
    except (UnicodeEncodeError, AttributeError, TypeError):
        return fallback


def build_jad(meta, base):
    mf = meta['midlet']
    lines = [
        'MIDlet-Name: ' + _ascii_safe(mf['MIDlet-Name'], os.path.splitext(meta['ascii'])[0]),
        'MIDlet-Version: ' + (mf.get('MIDlet-Version') or '1.0.0'),
        'MIDlet-Vendor: ' + (mf.get('MIDlet-Vendor') or 'Unknown'),
        'MIDlet-Jar-URL: %s/jar/%s/%s' % (base, meta['code'], quote(meta['ascii'])),
        'MIDlet-Jar-Size: ' + str(meta['size']),
        'MIDlet-Jar-SHA-1: ' + meta['sha1'],
    ]
    if mf.get('MicroEdition-Profile'):
        lines.append('MicroEdition-Profile: ' + mf['MicroEdition-Profile'])
    if mf.get('MicroEdition-Configuration'):
        lines.append('MicroEdition-Configuration: ' + mf['MicroEdition-Configuration'])
    for m in mf.get('midlets', []):
        lines.append('MIDlet-%d: %s,%s,%s' % (m['n'], m['name'], m['icon'], m['cls']))
    return '\r\n'.join(lines) + '\r\n'


# ----------------------------------------------------------------------------
# Хранилище
# ----------------------------------------------------------------------------
def store_save(meta, blob):
    with LOCK:
        code = meta['code']
        INDEX[code] = meta
        with open(os.path.join(FILES_DIR, code + '.json'), 'w', encoding='utf-8') as f:
            json.dump(meta, f, ensure_ascii=False)
        with open(os.path.join(FILES_DIR, code + '.bin'), 'wb') as f:
            f.write(blob)


def store_get(code):
    with LOCK:
        m = INDEX.get(code)
        if m and time.time() > m['expires']:
            store_delete(code)
            return None
        return m


def store_delete(code):
    INDEX.pop(code, None)
    for suffix in ('.json', '.bin'):
        try:
            os.remove(os.path.join(FILES_DIR, code + suffix))
        except OSError:
            pass


def store_load_all():
    for fn in os.listdir(FILES_DIR):
        if not fn.endswith('.json'):
            continue
        try:
            with open(os.path.join(FILES_DIR, fn), encoding='utf-8') as f:
                meta = json.load(f)
            code = meta['code']
            if os.path.exists(os.path.join(FILES_DIR, code + '.bin')):
                INDEX[code] = meta
        except Exception:
            continue


def cleanup_loop():
    while True:
        time.sleep(600)
        with LOCK:
            stale = [c for c, m in INDEX.items() if time.time() > m['expires']]
        for c in stale:
            store_delete(c)


# ----------------------------------------------------------------------------
# HTML-страницы
# ----------------------------------------------------------------------------
def page_mobile_index():
    return ('<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
            '<title>WAP Drop</title></head><body><p><b>WAP DROP</b><br>Получение файлов на телефон</p>'
            '<p>Введите код, полученный на компьютере:</p>'
            '<form action="/f" method="get"><p><input type="text" name="q" maxlength="8"> '
            '<input type="submit" value="Открыть"></p></form>'
            '<p>Пример: адрес вида сайт/f/k7m2xq</p></body></html>')


def page_download(meta):
    code, a = meta['code'], meta['ascii']
    size = fmt_size(meta['size'])
    kind = {'jar': 'Java-игра/приложение', 'mp3': 'Музыка MP3', 'bin': 'Файл'}.get(meta['type'], 'Файл')
    big = meta['size'] > 1536 * 1024
    h = ['<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8">',
         '<title>' + esc(a) + '</title></head><body>',
         '<p><b>WAP DROP</b></p><hr>',
         '<p><b>' + esc(a) + '</b><br>' + size + '<br>' + kind + '</p>']
    if meta['type'] == 'jar' and meta.get('midlet'):
        h.append('<p><a href="/jad/' + code + '">[ УСТАНОВИТЬ (JAD) ]</a></p>')
    h.append('<p><a href="/d/' + code + '">[ СКАЧАТЬ ФАЙЛ ]</a></p>')
    if big:
        h.append('<p><b>!</b> Файл больше 1,5 МБ — может не скачаться на телефон. Лучше используйте JAD или файл поменьше.</p>')
    h.append('<p>Если телефон спросит — выбирайте «Сохранить».</p><hr><p>Файл хранится 24 ч.</p></body></html>')
    return ''.join(h)


def page_error(msg):
    return ('<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8">'
            '<title>WAP Drop</title></head><body><p><b>WAP DROP</b></p><p>' + esc(msg) + '</p>'
            '<p><a href="/m">На главную</a></p></body></html>')


def page_upload_result(meta):
    base = meta.get('base', '')
    code = meta['code']
    links = ['<p>Страница для телефона:<br><b>%s/f/%s</b></p>' % (esc(base), code),
             '<p>Прямая ссылка: <a href="/d/%s">/d/%s</a></p>' % (code, code)]
    if meta['type'] == 'jar' and meta.get('midlet'):
        links.append('<p>JAD-установка: <a href="/jad/%s">/jad/%s</a></p>' % (code, code))
    html = ('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Загружено</title></head><body>'
            '<h1>Файл загружен</h1><p>%s — %s</p>%s'
            '<p><a href="/">Загрузить ещё</a></p></body></html>' %
            (esc(meta['ascii']), fmt_size(meta['size']), ''.join(links)))
    return html


# ----------------------------------------------------------------------------
# Multipart-парсер (для формы без JavaScript)
# ----------------------------------------------------------------------------
def parse_multipart(body, content_type):
    m = re.search(r'boundary="?([^";]+)"?', content_type or '', re.I)
    if not m:
        return None, None
    bnd = b'--' + m.group(1).encode()
    parts = body.split(bnd)
    fname, blob = None, None
    for part in parts[1:]:
        if part[:2] == b'--':
            break
        part = part.lstrip(b'\r\n')
        hdrend = part.find(b'\r\n\r\n')
        if hdrend < 0:
            continue
        headers = part[:hdrend].decode('utf-8', 'replace')
        data = part[hdrend + 4:]
        if data.endswith(b'\r\n'):
            data = data[:-2]
        if 'filename="' in headers:
            fm = re.search(r'filename="([^"]*)"', headers)
            if fm and fm.group(1):
                fname = os.path.basename(fm.group(1).replace('\\', '/'))
                blob = data
    return fname, blob


# ----------------------------------------------------------------------------
# HTTP-обработчик
# ----------------------------------------------------------------------------
MOBILE_UA = re.compile(r'opera\s*mini|operamini|midp|j2me|obml|nokia|s40|series40', re.I)


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'WapDrop/1.0'

    def log_message(self, fmt, *args):
        sys.stderr.write('[%s] %s\n' % (self.log_date_time_string(), fmt % args))

    # --- низкоуровневые помощники ------------------------------------------
    def base_url(self):
        if BASE_URL:
            return BASE_URL
        host = self.headers.get('X-Forwarded-Host') or self.headers.get('Host') or ('localhost:%d' % PORT)
        proto = (self.headers.get('X-Forwarded-Proto') or 'http').split(',')[0].strip()
        return '%s://%s' % (proto, host)

    def send(self, status, ctype, body, extra=None):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Date', http_now())
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def send_html(self, body, status=200):
        self.send(status, 'text/html; charset=utf-8', body)

    def send_file_download(self, meta, ctype):
        path = os.path.join(FILES_DIR, meta['code'] + '.bin')
        try:
            size = os.path.getsize(path)
        except OSError:
            self.send_html(page_error('Файл не найден.'), 404)
            return
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(size))
        self.send_header('Content-Disposition', 'attachment; filename="%s"' % meta['ascii'])
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Accept-Ranges', 'none')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        if self.command == 'HEAD':
            return
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def is_mobile(self):
        # Заголовки, которые прокси Opera Mini добавляет к своим запросам
        if self.headers.get('X-OperaMini-Phone-UA') or self.headers.get('X-OperaMini-Features'):
            return True
        return bool(MOBILE_UA.search(self.headers.get('User-Agent', '') or ''))

    # --- маршруты -----------------------------------------------------------
    def do_GET(self):
        self.route('GET')

    def do_HEAD(self):
        self.route('HEAD')

    def do_POST(self):
        self.route('POST')

    def do_PUT(self):
        self.route('PUT')

    def serve_static(self, name):
        full = os.path.normpath(os.path.join(PUBLIC, name))
        if not full.startswith(PUBLIC):
            self.send_html(page_error('404'), 404)
            return
        try:
            with open(full, 'rb') as f:
                data = f.read()
        except OSError:
            self.send_html(page_error('404'), 404)
            return
        ct = 'text/html; charset=utf-8' if name.endswith('.html') else 'application/javascript; charset=utf-8'
        if name.endswith('.css'):
            ct = 'text/css; charset=utf-8'
        if name.endswith(('.png', '.ico')):
            ct = 'image/png'
        self.send(200, ct, data)

    def read_body(self):
        try:
            length = int(self.headers.get('Content-Length') or '0')
        except ValueError:
            length = 0
        if length <= 0:
            return b''
        if length > MAX_UPLOAD + 1024 * 1024:
            # читаем и отбрасываем, чтобы клиент не повис
            self.rfile.read(length)
            raise ValueError('Слишком большой файл (лимит %d МБ)' % (MAX_UPLOAD // 1048576))
        return self.rfile.read(length)

    def do_POST_upload(self):
        body = self.read_body()
        ct = self.headers.get('Content-Type', '')
        if 'multipart/form-data' in ct.lower():
            fname, blob = parse_multipart(body, ct)
        else:
            fname, blob = None, None
        if not fname or blob is None:
            self.send_html(page_error('Файл не выбран.'), 400)
            return
        meta = self.save_file(fname, blob)
        self.send_response(303)
        self.send_header('Location', '/uploaded/%s' % meta['code'])
        self.send_header('Content-Length', '0')
        self.end_headers()

    def save_file(self, fname, blob):
        if len(blob) > MAX_UPLOAD:
            raise ValueError('too big')
        info = sniff_and_describe(blob, fname)
        a = ascii_name(fname)
        sha1 = hashlib.sha1(blob).hexdigest()
        sha256 = hashlib.sha256(blob).hexdigest()
        with LOCK:
            for _ in range(50):
                code = gen_code()
                if code not in INDEX:
                    break
        meta = {
            'code': code,
            'name': fname,
            'ascii': a,
            'size': len(blob),
            'type': info['type'],
            'midlet': info['midlet'],
            'sha1': sha1,
            'sha256': sha256,
            'created': int(time.time()),
            'expires': time.time() + FILE_TTL_HOURS * 3600,
        }
        store_save(meta, blob)
        return meta

    def api_upload(self):
        # raw-загрузка с десктопа: PUT/POST /api/upload?name=...
        qs = parse_qs(urlparse(self.path).query)
        name = (qs.get('name') or [''])[0] or 'file'
        body = self.read_body()
        if not body:
            self.send(400, 'application/json', '{"ok":false,"error":"Пустой файл"}')
            return
        meta = self.save_file(name, body)
        base = self.base_url()
        payload = {
            'ok': True, 'code': meta['code'], 'name': meta['name'], 'ascii': meta['ascii'],
            'size': meta['size'], 'type': meta['type'],
            'hasJad': bool(meta['type'] == 'jar' and meta.get('midlet')),
            'page': base + '/f/' + meta['code'],
            'direct': base + '/d/' + meta['code'],
            'jad': (base + '/jad/' + meta['code']) if (meta['type'] == 'jar' and meta.get('midlet')) else None,
            'sha256': meta['sha256'],
            'expiresInHours': FILE_TTL_HOURS,
        }
        self.send(200, 'application/json', json.dumps(payload, ensure_ascii=False))

    # Диспетчер POST/PUT
    def route_post(self):
        if self.path.startswith('/api/upload'):
            self.api_upload()
        elif self.path == '/upload':
            self.do_POST_upload()
        else:
            self.send_html(page_error('Неизвестный запрос.'), 404)

    def route(self, method):
        if method in ('POST', 'PUT'):
            try:
                self.route_post()
            except ValueError as e:
                self.send(413, 'text/plain; charset=utf-8', str(e))
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:
                try:
                    self.send(500, 'text/plain; charset=utf-8', 'Ошибка: %s' % e)
                except Exception:
                    pass
            return
        # GET/HEAD обрабатывает исходный route — см. ниже
        self.route_get(method)

    def route_get(self, method):
        # Полный маршрут GET/HEAD (перемещён сюда из route())
        u = urlparse(self.path)
        path = unquote(u.path)
        qs = parse_qs(u.query)

        if path in ('/', '/index.html'):
            if self.is_mobile():
                self.send_html(page_mobile_index())
            else:
                self.serve_static('index.html')
            return
        if path == '/m':
            self.send_html(page_mobile_index())
            return
        if path == '/f':
            code = (qs.get('q') or [''])[0].strip().lower()
            if re.fullmatch(r'[a-z0-9]{4,10}', code):
                self.send_response(302)
                self.send_header('Location', '/f/' + code)
                self.send_header('Content-Length', '0')
                self.end_headers()
            else:
                self.send_html(page_mobile_index())
            return
        m = re.fullmatch(r'/f/([a-z0-9]{4,10})', path)
        if m:
            meta = store_get(m.group(1))
            if not meta:
                self.send_html(page_error('Файл не найден или срок хранения истёк.'), 404)
            else:
                self.send_html(page_download(meta))
            return
        m = re.fullmatch(r'/uploaded/([a-z0-9]{4,10})', path)
        if m:
            meta = store_get(m.group(1))
            if not meta:
                self.send_html(page_error('Файл не найден.'), 404)
            else:
                self.send_html(page_upload_result(meta))
            return
        m = re.fullmatch(r'/d(/([a-z0-9]{4,10}))?(/.*)?', path)
        if m and m.group(2):
            meta = store_get(m.group(2))
            if not meta:
                self.send_html(page_error('Файл не найден или срок хранения истёк.'), 404)
            else:
                self.send_file_download(meta, 'application/octet-stream')
            return
        m = re.fullmatch(r'/jar/([a-z0-9]{4,10})(/.*)?', path)
        if m:
            meta = store_get(m.group(1))
            if not meta:
                self.send_html(page_error('Файл не найден.'), 404)
            else:
                self.send_file_download(meta, 'application/java-archive')
            return
        m = re.fullmatch(r'/jad/([a-z0-9]{4,10})', path)
        if m:
            meta = store_get(m.group(1))
            if not meta or meta['type'] != 'jar' or not meta.get('midlet'):
                self.send_html(page_error('JAD недоступен для этого файла.'), 404)
            else:
                jad = build_jad(meta, self.base_url())
                self.send(200, 'text/vnd.sun.j2me.app-descriptor', jad.encode('ascii'),
                          {'Content-Disposition': 'attachment; filename="%s.jad"' % os.path.splitext(meta['ascii'])[0]})
            return
        if path == '/health':
            self.send(200, 'text/plain', 'ok')
            return
        if path == '/favicon.ico':
            self.send(404, 'text/plain', '')
            return
        if re.fullmatch(r'/[a-z0-9_.-]+(/[a-z0-9_.-]+)*', path) and \
                os.path.exists(os.path.join(PUBLIC, path.lstrip('/'))):
            self.serve_static(path.lstrip('/'))
            return
        m = re.fullmatch(r'/([a-z0-9]{5,8})', path)
        if m:
            self.send_response(302)
            self.send_header('Location', '/f/' + m.group(1))
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        self.send_html(page_error('Страница не найдена.'), 404)


def main():
    store_load_all()
    t = threading.Thread(target=cleanup_loop, daemon=True)
    t.start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    sys.stderr.write('WAP Drop слушает http://%s:%d (лимит %d МБ, TTL %.0f ч)\n' %
                     (HOST, PORT, MAX_UPLOAD // 1048576, FILE_TTL_HOURS))
    srv.serve_forever()


if __name__ == '__main__':
    main()
