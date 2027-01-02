# Are the app's numbers the same as the training data's? Real programs are read twice: by the library EMBER2024 was made with, and
# by the app's own code. usage: parity.py libhorusml.so [folder or file ...]
import collections, ctypes, json, os, sys, time
import numpy as np
from unittest import mock
for m in ('signify', 'signify.authenticode', 'signify.exceptions', 'signify.authenticode.signed_pe', 'signify.x509', 'signify.fingerprinter'):
    sys.modules.setdefault(m, mock.MagicMock())   # signatures are not compared
import thrember.features as T
lib = ctypes.CDLL(os.path.abspath(sys.argv[1])); N = lib.horus_count()
lib.horus_file.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]; lib.horus_line.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
X = T.PEFeatureExtractor(); X.features = [f for f in X.features if f.name not in ('authenticode', 'pefilewarnings')]
files = []
for a in sys.argv[2:]:
    files += [a] if os.path.isfile(a) else [os.path.join(d, f) for d, _, fs in os.walk(a) for f in fs if f.lower().endswith(('.exe', '.dll', '.sys', '.pyd', '.ocx', '.scr'))]
import random; random.Random(7).shuffle(files); files = files[:int(os.environ.get('MOST', '1000000'))]
seen = set(); ok = 0; bad = collections.Counter(); n = 0; tc = tp = 0
start = time.time()
for p in files:
    if time.time() - start > 60 * float(os.environ.get('MINUTES', 1000)): break
    try:
        if not 0 < os.path.getsize(p) < 30e6: continue
        b = open(p, 'rb').read()
    except OSError: continue
    if hash(b) in seen: continue
    seen.add(hash(b))
    a = np.zeros(N, np.float32); c = np.zeros(N, np.float32); m = np.zeros(3)
    t = time.time(); ra = lib.horus_file(b, len(b), a.ctypes.data); tc += time.time() - t
    t = time.time()
    try: j = X.raw_features(b)
    except Exception as e: continue
    tp += time.time() - t
    s = json.dumps({k: v for k, v in j.items()}).encode(); rc = lib.horus_line(s, len(s), c.ctypes.data, m.ctypes.data)
    n += 1
    if ra != rc: bad['readable by one only'] += 1; print('READ', p, ra, rc); continue
    d = np.where(np.abs(a - c) > 1e-4 * np.maximum(1, np.abs(c)))[0]
    if len(d) == 0: ok += 1
    else:
        for i in d: bad[int(i)] += 1
        if len(bad) < 200: print('DIFF', os.path.basename(p), [(int(i), float(a[i]), float(c[i])) for i in d[:6]], len(d))
print(f'PARITY files={n} same={ok} ({100*ok/max(1,n):.2f}%) numbers={N} time: app {tc:.1f}s, library {tp:.1f}s'); print('most often different:', bad.most_common(12))
