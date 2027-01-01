# Measures real programs (never run) for the file model: clean_set.py lib tasks.json out.npz. Keeps the numbers only, for programs without
# a signature inside (the model is not asked about the others), and the share of signed ones.
import collections, concurrent.futures as cf, ctypes, hashlib, io, json, os, struct, sys, urllib.request, zipfile
import numpy as np
lib = ctypes.CDLL(os.path.abspath(sys.argv[1])); N = lib.horus_count(); lib.horus_file.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
c = collections.Counter()
def signed(b):
    try:
        nt = struct.unpack_from('<I', b, 60)[0]; o = nt + 24; d = o + (112 if struct.unpack_from('<H', b, o)[0] == 0x20b else 96) + 32
        a, n = struct.unpack_from('<II', b, d); return a > 0 and n > 0
    except struct.error: return False
def one(b, t, name):
    if b[:2] != b'MZ' or len(b) > 64 << 20: return []
    v = np.zeros(N, np.float32)
    if lib.horus_file(b, len(b), v.ctypes.data) != 1: return []
    if signed(b): c['signed'] += 1; return []
    c['unsigned'] += 1; return [(v, t['id'], name, hashlib.sha256(b).hexdigest())]
def task(t):
    try:
        r = urllib.request.Request(t['url'], headers={'User-Agent': 'winget-cli'})
        with urllib.request.urlopen(r, timeout=60) as h:
            b = h.read((150 << 20) + 1)
    except Exception as e: c['not downloaded'] += 1; return []
    if len(b) > 150 << 20: c['too big'] += 1; return []
    if hashlib.sha256(b).hexdigest() != t['sha']: c['changed since'] += 1; return []
    c['downloaded'] += 1
    if b[:4] == b'PK\3\4':
        out = []
        try:
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                for i in [i for i in z.infolist() if i.filename.lower().endswith(('.exe', '.dll')) and i.file_size < 64 << 20 and not i.flag_bits & 1][:12]: out += one(z.read(i), t, i.filename)
        except Exception: pass
        return out
    return one(b, t, '(installer)' if t['type'] not in ('portable', '') else '(program)')
R = []
with cf.ThreadPoolExecutor(6) as ex:
    for x in ex.map(task, json.load(open(sys.argv[2]))): R += x
print('OUT', dict(c))
np.savez_compressed(sys.argv[3], X=np.stack([r[0] for r in R]) if R else np.zeros((0, N), np.float32), id=np.array([r[1] for r in R]), name=np.array([r[2] for r in R]), sha=np.array([r[3] for r in R]))
