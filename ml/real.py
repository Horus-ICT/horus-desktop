# The model on real programs: every program in the folders given, the ones it flags printed. usage: real.py lib model folder ...
import collections, ctypes, hashlib, json, os, sys
import numpy as np
lib = ctypes.CDLL(os.path.abspath(sys.argv[1])); b = open(sys.argv[2], 'rb').read(); lib.horus_load.argtypes = [ctypes.c_char_p, ctypes.c_size_t]; assert lib.horus_load(b, len(b)) == 1
lib.horus_judge.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
out = []
for root in sys.argv[3:]:
    n = 0; f = collections.Counter(); seen = set()
    for d, _, fs in os.walk(root):
        for x in fs:
            p = os.path.join(d, x)
            try:
                if not 1000 < os.path.getsize(p) < 64 << 20: continue
                with open(p, 'rb') as h:
                    if h.read(2) != b'MZ': continue
                    data = b'MZ' + h.read()
            except OSError: continue
            s = hashlib.sha256(data).hexdigest()
            if s in seen: continue
            seen.add(s); r = np.zeros(4)
            if not lib.horus_judge(data, len(data), r.ctypes.data): continue
            n += 1
            if r[0] >= r[2]: f['danger' if r[0] >= r[3] else 'suspicious'] += 1; out.append({'path': p, 'score': round(float(r[0]), 4), 'kind': int(r[1]), 'level': 'danger' if r[0] >= r[3] else 'suspicious', 'sha256': s})
    print('OUT', root, 'programs', n, dict(f), flush=True)
json.dump(out, open('flagged.json', 'w'))
