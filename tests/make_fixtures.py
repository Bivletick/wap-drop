# Генерирует тестовые фикстуры: валидный .jar с MIDlet-манифестом и фейковый .mp3
import io
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
os.makedirs(HERE, exist_ok=True)


def crc32(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def make_jar(path):
    manifest = (
        'Manifest-Version: 1.0\r\n'
        'MIDlet-Name: Snaiper Test\r\n'
        'MIDlet-Version: 2.1.3\r\n'
        'MIDlet-Vendor: WapDrop Soft\r\n'
        'MIDlet-1: Snaiper Test, /icon.png, com/wd/Main\r\n'
        'MIDlet-2: Helper,, com/wd/Helper\r\n'
        'MicroEdition-Profile: MIDP-2.0\r\n'
        'MicroEdition-Configuration: CLDC-1.1\r\n'
        'Created-By: 1.6.0 (Sun)\r\n'
        '\r\n'
    ).encode()
    # длинная строка с переносом по 72 байта — проверка склейки continuation-строк
    long_val = 'X' * 120
    manifest += ('Test-Long-Attr: ' + long_val[:70] + '\r\n ' + long_val[70:] + '\r\n').encode()

    entries = [
        ('META-INF/', None),
        ('META-INF/MANIFEST.MF', manifest),
        ('com/wd/Main.class', bytes(range(256)) * 20),
        ('com/wd/Helper.class', b'\x00\x01\x02' * 100),
        ('icon.png', b'\x89PNG\r\n\x1a\n' + os.urandom(64)),
        ('res/data.bin', os.urandom(2048)),
    ]

    out = io.BytesIO()
    central = []
    for name, data in entries:
        is_dir = data is None
        data = data or b''
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        cdata = comp.compress(data) + comp.flush() if data else b''
        method = 8 if data else 0
        nh = name.encode()
        off = out.tell()
        out.write(struct.pack('<4s5H3I2H', b'PK\x03\x04', 20, 0, method, 0, 0,
                              crc32(data), len(cdata), len(data), len(nh), 0))
        out.write(nh)
        out.write(cdata)
        central.append((name, method, crc32(data), len(cdata), len(data), off, len(nh)))
    cd_off = out.tell()
    for name, method, crc, cs, us, off, nl in central:
        nh = name.encode()
        out.write(struct.pack('<4s6H3I5H2I', b'PK\x01\x02', 20, 20, 0, method, 0, 0,
                              crc, cs, us, nl, 0, 0, 0, 0, 0, off))
        out.write(nh)
    cd_size = out.tell() - cd_off
    out.write(struct.pack('<4s4H2IH', b'PK\x05\x06', 0, 0, len(central), len(central),
                          cd_size, cd_off, 0))
    with open(path, 'wb') as f:
        f.write(out.getvalue())
    return out.getvalue()


def make_mp3(path, seconds=30):
    # Валидный ID3v2-заголовок + кадры MPEG-1 Layer III 128kbps 44100Hz
    frame = bytes([0xFF, 0xFB, 0x90, 0x00]) + b'\x00' * 413
    body = frame * (seconds * 38)
    tag = b'ID3\x04\x00\x00\x00\x00\x00\x00'
    with open(path, 'wb') as f:
        f.write(tag + body)
    return tag + body


jar = make_jar(os.path.join(HERE, 'test.jar'))
mp3 = make_mp3(os.path.join(HERE, 'test.mp3'))
print('test.jar', len(jar), 'bytes; test.mp3', len(mp3), 'bytes')
