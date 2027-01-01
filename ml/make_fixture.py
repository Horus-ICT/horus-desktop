# A small harmless program file made by hand (it cannot do anything) and what the training data's own library measures in it, so that
# test_filemodel holds the app's reader to that library on every build. usage: make_fixture.py libhorusml.so tests/data/pe
import ctypes, json, os, random, struct, sys
from unittest import mock
import numpy as np
for m in ('signify', 'signify.authenticode', 'signify.x509'): sys.modules.setdefault(m, mock.MagicMock())
import thrember.features as T
lib = ctypes.CDLL(os.path.abspath(sys.argv[1])); N = lib.horus_count()
lib.horus_line.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
def program(plus):
    r = random.Random(7 + plus); rva = 0x2000; base = 0x400; d = bytearray()
    libs = [('KERNEL32.dll', ['CreateFileW', 'ReadFile', 'ExitProcess', 'VirtualAlloc']), ('WS2_32.dll', [3, 23, 115]), ('OLEAUT32.dll', [2, 6, 999]), ('custom.dll', ['?odd@@YAXXZ', 77])]
    size = 8 if plus else 4; flag = 1 << 63 if plus else 1 << 31
    desc = bytearray(20 * (len(libs) + 1)); body = bytearray(); start = rva + len(desc)
    for i, (name, fns) in enumerate(libs):
        names = {}
        for f in fns:
            if isinstance(f, str): names[f] = start + len(body); body += struct.pack('<H', 1) + f.encode() + b'\0'; body += b'\0' * (len(body) % 2)
        nm = start + len(body); body += name.encode() + b'\0'; body += b'\0' * (-len(body) % 8)
        t = b''.join((flag | f if isinstance(f, int) else names[f]).to_bytes(size, 'little') for f in fns) + bytes(size)
        ilt = start + len(body); body += t; iat = start + len(body); body += t
        struct.pack_into('<5I', desc, 20 * i, ilt, 0, 0, nm, iat)
    data = bytes(desc + body); data += b'http://example.test/ GET / cookie password\0' + bytes(r.randrange(256) for _ in range(3000)); data += bytes(-len(data) % 512)
    code = bytes(r.choice(b'\x55\x8b\xec\x90\xc3\x00\xff') for _ in range(0xC00 - base))
    exp_at = rva + len(data)
    e_names = [b'RunMe\0', b'StopMe\0']; e = bytearray(40); fo = exp_at + 40; no = fo + 8; oo = no + 8; so = oo + 4
    struct.pack_into('<IIHHIIIIIII', e, 0, 0, 0, 0, 0, so, 1, 2, 2, fo, no, oo)
    e += struct.pack('<4I2H', 0x1010, 0x1020, so, so + 6, 0, 1) + b''.join(e_names); data += bytes(e); data += bytes(-len(data) % 512)
    dos = bytearray(0x80); dos[:2] = b'MZ'; struct.pack_into('<13H', dos, 2, 0x90, 3, 0, 4, 0, 0xffff, 0, 0xb8, 0, 0, 0, 0x40, 0); dos[0x4e:0x4e + 39] = b'!This program cannot be run in DOS mode'[:39]
    key = 0x1234abcd; rich = struct.pack('<4I', 0x536e6144 ^ key, key, key, key) + b''.join(struct.pack('<2I', a ^ key, b ^ key) for a, b in ((0x1047809, 5), (0x1057809, 12), (0xff7809, 1))) + b'Rich' + struct.pack('<I', key)
    rich += bytes(-len(rich) % 16); nt = 0x80 + len(rich); struct.pack_into('<I', dos, 60, nt)
    dirs = [(0, 0)] * 16; dirs[0] = (exp_at, 60); dirs[1] = (rva, len(desc))
    opt = struct.pack('<HBBIIIII', 0x20b if plus else 0x10b, 14, 29, len(code), len(data), 0, 0x1010, 0x1000) + (b'' if plus else struct.pack('<I', rva))
    opt += struct.pack('<Q' if plus else '<I', 0x140000000 if plus else 0x400000) + struct.pack('<IIHHHHHHIIIIHH', 0x1000, 512, 6, 0, 1, 2, 6, 1, 0, 0x4000, base, 0, 2, 0x8160)
    opt += struct.pack('<4Q' if plus else '<4I', 0x100000, 0x1000, 0x100000, 0x1000) + struct.pack('<II', 0, 16) + b''.join(struct.pack('<II', *x) for x in dirs)
    sec = b''
    for n, va, raw, off, fl in ((b'.text', 0x1000, code, base, 0x60000020), (b'.DATA', rva, data, 0xC00, 0xC0000040), (b'.bss', 0x4000, b'', 0, 0xC0000080)):
        sec += n.ljust(8, b'\0') + struct.pack('<IIIIIIHHI', len(raw) - 3 if raw else 0x200, va, len(raw), off if raw else 0, 0, 0, 0, 0, fl)
    head = bytes(dos) + rich + b'PE\0\0' + struct.pack('<HHIIIHH', 0x8664 if plus else 0x14c, 3, 0x66000000, 0, 0, len(opt), 0x22 if plus else 0x102) + opt + sec
    assert len(head) <= base
    return head.ljust(base, b'\0') + code + data + b'data kept after the program ends, like an installer ' * 9
X = T.PEFeatureExtractor(); X.features = [f for f in X.features if f.name not in ('authenticode', 'pefilewarnings')]
for plus in (0, 1):
    b = program(plus); j = X.raw_features(b); s = json.dumps(j).encode(); v = np.zeros(N, np.float32); m = np.zeros(3)
    assert lib.horus_line(s, len(s), v.ctypes.data, m.ctypes.data) == 1
    p = f'{sys.argv[2]}/made{64 if plus else 32}'; open(p + '.bin', 'wb').write(b); open(p + '.numbers', 'wb').write(v.tobytes())
    print(p, len(b), 'imports', {k: len(x) for k, x in j['imports'].items()}, 'exports', j['exports'], 'sections', [x['name'] for x in j['section']['sections']], 'rich', len(j['richheader']), 'entry', j['section']['entry'], 'overlay', j['section']['overlay'])
