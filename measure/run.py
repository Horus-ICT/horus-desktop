import base64, collections, ctypes, io, json, multiprocessing as mp, os, re, sys, urllib.request, zipfile
import numpy as np
from huggingface_hub import hf_hub_download, list_repo_files
lib = ctypes.CDLL('./measure/libscore.so')
lib.horus_score.argtypes = [ctypes.POINTER(ctypes.c_double), ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
API = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "MiniDumpWriteDump", "LsaRetrievePrivateData"]
STEP = 10
P = json.load(urllib.request.urlopen('https://github.com/Horus-ICT/horus-intel/releases/download/intel/horus-intel.json'))
raw = base64.b64decode(P['malware']['short']['b64'])
KNOWN = {raw[i:i+8].hex() for i in range(0, len(raw), 8)} | {h.lower()[:16] for h in P['malware']['sha256']}
import thrember
EX = thrember.PEFeatureExtractor() if hasattr(thrember, 'PEFeatureExtractor') else __import__('thrember.features', fromlist=['x']).PEFeatureExtractor()
def one(a):
    src, week, line = a
    r = json.loads(line)
    if r.get('label') is None: return None
    h = (ctypes.c_double * 256)(*[float(x) for x in r['histogram']])
    imp = {f for l in r.get('imports', {}).values() for f in l}
    apis = '\0'.join(x for x in API if x in imp).encode().replace(b'\0', b' ')
    au = r.get('authenticode') or {}
    signed = int(au.get('num_certs', 0) > 0 and not au.get('parse_error') and not au.get('self_signed'))
    known = int(r['sha256'][:16].lower() in KNOWN)
    s = lib.horus_score(h, apis, signed, known, 1)
    ent = -sum((x := v / max(1, sum(h))) * np.log2(x) for v in h if v)
    try: vec = EX.process_raw_features(r)
    except Exception: vec = None
    return src, week, int(r['label']), known, signed, s, float(ent), r.get('family') or '', vec, r['sha256']
def lines():
    for src, name, step in (('Win32', 'Win32_test.zip', STEP), ('Win64', 'Win64_test.zip', STEP), ('.NET', 'Dot_Net_test.zip', STEP), ('hard', 'challenge.zip', 1)):
        z = zipfile.ZipFile(hf_hub_download(repo_id='joyce8/EMBER2024', filename=name, repo_type='dataset'))
        for m in sorted(z.namelist()):
            if m.endswith('/') : continue
            for i, l in enumerate(z.open(m)):
                if i % step == 0:
                    if src == 'hard' and b'"histogram"' not in l: continue
                    yield src, os.path.basename(m), l
        print('OUT read', name, len(z.namelist()), 'parts, e.g.', z.namelist()[:2], flush=True)
def pct(a, b): return f'{a}/{b} = {100*a/max(1,b):.2f}%'
if __name__ == '__main__':
    ft = collections.Counter(); R = []; seen = set(); dup = 0
    with mp.Pool() as p:
        for x in p.imap(one, lines(), chunksize=64):
            if x and x[9] not in seen: seen.add(x[9]); R.append(x)
            elif x: dup += 1
    print('OUT repeated lines left out', dup)
    print('OUT files', len(R), collections.Counter((r[0], r[2]) for r in R))
    print('OUT pack', P['generatedAt'], len(KNOWN))
    for src in ('ALL', 'Win32', 'Win64', '.NET', 'hard'):
        q = [r for r in R if (r[0] == src or (src == 'ALL' and r[0] != 'hard'))]
        m = [r for r in q if r[2] == 1]; b = [r for r in q if r[2] == 0]
        print('OUT RULES', src, '| malware shown (30+):', pct(sum(r[5] >= 30 for r in m), len(m)), '| called danger (70+):', pct(sum(r[5] >= 70 for r in m), len(m)),
              '| in the list:', pct(sum(r[3] for r in m), len(m)), '| ordinary shown:', pct(sum(r[5] >= 30 for r in b), len(b)), '| ordinary danger:', pct(sum(r[5] >= 70 for r in b), len(b)))
    fam = collections.defaultdict(lambda: [0, 0])
    for r in R:
        if r[2] == 1 and r[0] != 'hard' and r[7]: fam[r[7]][0] += r[5] >= 30; fam[r[7]][1] += 1
    for f, (a, n) in sorted(fam.items(), key=lambda t: -t[1][1])[:20]: print('OUT FAMILY', f, pct(a, n))
    g = [r for r in R if r[0] != 'hard']
    print('OUT weight of each sign, malware/ordinary:', {k: (pct(sum(f(r) for r in g if r[2] == 1), sum(r[2] == 1 for r in g)), pct(sum(f(r) for r in g if r[2] == 0), sum(r[2] == 0 for r in g))) for k, f in (('signed', lambda r: r[4]), ('packed', lambda r: r[6] >= 7.25))})
    import lightgbm as lgb
    for rid, t in (('joyce8/EMBER2024-benchmark-models', 'model'), ('joyce8/EMBER2024', 'dataset')):
        print('OUT licence', rid, [l.strip() for l in open(hf_hub_download(repo_id=rid, filename='README.md', repo_type=t)) if 'license' in l.lower()][:4])
    files = [f for f in list_repo_files('joyce8/EMBER2024-benchmark-models')]; print('OUT models', files)
    V = [r for r in R if r[8] is not None]; X = np.stack([r[8] for r in V]); y = np.array([r[2] for r in V]); src = np.array([r[0] for r in V]); wk = np.array([r[1] for r in V])
    weeks = sorted(set(wk[src != 'hard'])); print('OUT parts', len(weeks), weeks[:3], weeks[-2:])
    byt = {}
    for t in ('Win32', 'Win64', '.NET'):
        ws = sorted(set(wk[src == t])); 
        for i, w in enumerate(ws): byt[w] = i < len(ws) / 2
    cal = np.array([byt.get(w, False) for w in wk]) & (src != 'hard'); ev = ~cal & (src != 'hard')
    for f in files:
        if not f.endswith('.model') or not re.search(r'(PE|all|Win32|Win64|Dot)', f, re.I) or re.search('family|behav|pack|expl|group|prop', f, re.I): continue
        path = hf_hub_download(repo_id='joyce8/EMBER2024-benchmark-models', filename=f)
        bst = lgb.Booster(model_file=path)
        if bst.num_feature() != X.shape[1]: print('OUT skip', f, bst.num_feature(), X.shape[1]); continue
        s = bst.predict(X)
        only = np.ones(len(y), bool)
        for t in ('Win32', 'Win64', 'Dot_Net'):
            if t in f: only = src == ('.NET' if t == 'Dot_Net' else t)
        for target in (0.01, 0.001):
            c = np.sort(s[cal & only & (y == 0)])
            if not len(c): continue
            th = c[min(len(c) - 1, int(len(c) * (1 - target)))]
            hit = s > th
            m = ev & only & (y == 1); b = ev & only & (y == 0); h = src == 'hard'
            print('OUT MODEL', f, f'{os.path.getsize(path) >> 20} MB', f'aim {target:.1%} false alarms |', 'malware', pct(int(hit[m].sum()), int(m.sum())), '| ordinary', pct(int(hit[b].sum()), int(b.sum())), '| hard', pct(int(hit[h].sum()), int(h.sum())))
