# Trains the file model on EMBER2024 (measurements of files, never the files) and says how good it is on later weeks it never saw.
#   weeks 1-46 of the data: learning;  weeks 47-52: when to stop, and the alarm levels;  the 12 test weeks after: the result.
# CLEAN=folder adds programs people install (clean_set.py): four publishers in five to learning, the fifth only to measure false alarms.
# usage: train.py libhorusml.so out_folder [share of the learning weeks, 0-100]
import collections, concurrent.futures as cf, ctypes, json, multiprocessing as mp, os, re, struct, sys, time, zipfile
import numpy as np
LIB, OUT, SHARE = os.path.abspath(sys.argv[1]), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 45
lib = ctypes.CDLL(LIB); N = lib.horus_count()
lib.horus_line.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
lib.horus_load.argtypes = [ctypes.c_char_p, ctypes.c_size_t]; lib.horus_score.argtypes = [ctypes.c_void_p]; lib.horus_score.restype = ctypes.c_double
MACHINE, NETDIR = 688, 2157     # where the machine and the .NET address are among the numbers
SHA = re.compile(rb'"sha256": ?"([0-9a-f]{64})"'); FAM = re.compile(rb'"family": ?"([^"]*)"')

def part(a):
    path, member, out, share = a
    rows, meta, fam, got, seen, bad = [], [], [], 0, set(), 0
    buf = np.zeros(N, np.float32); m = np.zeros(3)
    with zipfile.ZipFile(path) as z, z.open(member) as h, open(out + '.f32', 'wb') as w:
        for line in h:
            s = SHA.search(line)
            if not s: continue
            k = s.group(1)
            if k in seen or int(k[:8], 16) % 100 >= share: continue
            seen.add(k)
            r = lib.horus_line(line, len(line), buf.ctypes.data, m.ctypes.data)
            if r != 1 or m[0] not in (0, 1): bad += 1; continue
            w.write(buf.tobytes()); meta.append((int(m[0]), int(m[1]), int(m[2]))); f = FAM.search(line); fam.append(f.group(1).decode() if f else ''); got += 1
    np.save(out + '.npy', np.array(meta, np.int32).reshape(-1, 3)); json.dump(fam, open(out + '.json', 'w'))
    return member, got, bad

def pack(bst, levels):
    """LightGBM's trees in the app's layout: children after their parent, thresholds rounded so that a 32-bit number falls on the same side."""
    o = [struct.pack('<4sII6d', b'HFM2', N, 0, *[x for l in levels for x in l])]; n_trees = 0
    for t in bst.dump_model()['tree_info']:
        nodes, leaves = [], []
        def walk(x):
            if 'leaf_value' in x and 'split_feature' not in x: leaves.append(x['leaf_value']); return ~(len(leaves) - 1)
            i = len(nodes); nodes.append(None)
            assert x['decision_type'] == '<=' and x['missing_type'] == 'None', x['missing_type']
            th = np.float32(x['threshold'])
            if float(th) > x['threshold']: th = np.nextafter(th, np.float32(-np.inf))
            nodes[i] = [th, x['split_feature'], 0, 0]
            nodes[i][2] = walk(x['left_child']); nodes[i][3] = walk(x['right_child'])
            return i
        walk(t['tree_structure']); n_trees += 1
        o.append(struct.pack('<H', len(nodes)) + b''.join(struct.pack('<fHhh', *n) for n in nodes) + np.array(leaves, np.float32).tobytes())
    b = b''.join(o); return b[:8] + struct.pack('<I', n_trees) + b[12:]

pct = lambda a, b: f'{int(a)}/{int(b)} = {100*a/max(1,b):.2f}%'
if __name__ == '__main__':
    from huggingface_hub import hf_hub_download
    import lightgbm as lgb
    os.makedirs(OUT, exist_ok=True); os.makedirs('/tmp/x', exist_ok=True); t0 = time.time()
    say = lambda *a: print(f'OUT {(time.time()-t0)/60:5.1f}m', *a, flush=True)
    sets = collections.defaultdict(list)     # (role, kind) -> files
    for kind, name in (('hard', 'challenge'), ('.NET', 'Dot_Net_test'), ('Win64', 'Win64_test'), ('Win32', 'Win32_test'), ('.NET', 'Dot_Net_train'), ('Win64', 'Win64_train'), ('Win32', 'Win32_train')):
        z = hf_hub_download(repo_id='joyce8/EMBER2024', filename=name + '.zip', repo_type='dataset', local_dir='/tmp/z')
        ms = sorted(m for m in zipfile.ZipFile(z).namelist() if m.endswith('.jsonl')); jobs = []
        for i, m in enumerate(ms):
            role = 'hard' if kind == 'hard' else 'test' if 'test' in name else 'learn' if i < len(ms) - 6 else 'level'
            out = f'/tmp/x/{name}_{i:02}'; sets[role].append((kind, out))
            jobs.append((z, m, out, {'hard': 100, 'test': 25, 'learn': SHARE, 'level': 60}[role]))
        with mp.Pool() as p: r = p.map(part, jobs, chunksize=1)
        os.remove(z); say(name, 'rows', sum(x[1] for x in r), 'unreadable', sum(x[2] for x in r))

    def load(role):
        X, y, kind, fam = [], [], [], []
        for k, f in sets[role]:
            m = np.load(f + '.npy')
            if not len(m): continue
            X.append(np.memmap(f + '.f32', np.float32, 'r', shape=(len(m), N))); y.append(m); kind += [k] * len(m); fam += json.load(open(f + '.json'))
        return X, np.concatenate(y), np.array(kind), np.array(fam)
    class Seq(lgb.Sequence):
        batch_size = 4096
        def __init__(s, a): s.a = a
        def __getitem__(s, i): return np.asarray(s.a[i], np.float64)
        def __len__(s): return len(s.a)
    P = dict(objective='binary', learning_rate=0.06, num_leaves=128, min_data_in_leaf=60, feature_fraction=0.25, bagging_fraction=0.7, bagging_freq=1, lambda_l2=2.0, max_bin=127,
             bin_construct_sample_cnt=60000, use_missing=False, metric=['average_precision', 'binary_logloss'], first_metric_only=False, num_threads=os.cpu_count(), seed=7, verbose=-1)
    Xl, yl, _, _ = load('learn'); Xv, yv, kv, _ = load('level')
    clean = None
    if os.environ.get('CLEAN'):
        Z = [np.load(os.path.join(os.environ['CLEAN'], f)) for f in sorted(os.listdir(os.environ['CLEAN'])) if f.endswith('.npz')]
        X, ids, names, shas = (np.concatenate([z[k] for z in Z]) for k in ('X', 'id', 'name', 'sha'))
        _, first = np.unique(shas, return_index=True); X, ids, names = X[first], ids[first], names[first]
        import hashlib
        # by publisher, so that the measured part shares no maker with the learned part
        learn = np.array([int(hashlib.sha256(i.split('.')[0].encode()).hexdigest()[:8], 16) % 5 != 0 for i in ids])
        say('real programs without a signature', len(ids), 'from', len(set(ids)), 'packages, learned', int(learn.sum()))
        WEIGHT = float(os.environ.get('WEIGHT', 20)); Xl.append(X[learn]); yl = np.concatenate([yl, np.tile(np.array([[0, 0, 0]], np.int32), (int(learn.sum()), 1))]); clean = X[~learn], ids[~learn], names[~learn]
    say('learning on', len(yl), 'files', dict(collections.Counter(yl[:, 0].tolist())), 'numbers', N, '| levels on', len(yv))
    OLD = os.environ.get('MODEL')     # a model already trained: only its alarm levels are set again, and it is measured
    if OLD:
        raw = open(OLD, 'rb').read(); assert lib.horus_load(raw, len(raw)) == 1
        def rows(a): a = np.ascontiguousarray(a, np.float32); return np.array([lib.horus_score(a.ctypes.data + 4 * N * i) for i in range(len(a))])
        def each(a):
            with cf.ThreadPoolExecutor(os.cpu_count()) as ex: return np.concatenate(list(ex.map(rows, np.array_split(np.asarray(a), min(64, len(a))))))
        score = lambda Xs: np.concatenate([each(a) for a in Xs])
    else:
        wl = np.ones(len(yl)); wl[len(yl) - (int(learn.sum()) if clean else 0):] = WEIGHT if clean else 1
        dl = lgb.Dataset([Seq(a) for a in Xl], yl[:, 0], weight=wl, params=P)
        wv = np.ones(len(yv)); wv[-1] = 1.001     # LightGBM 4.7 gives no loss for weighted learning when the other set's weights are all equal
        dv = lgb.Dataset([Seq(a) for a in Xv], yv[:, 0], weight=wv, reference=dl, params=P)
        stop = time.time() + 60 * float(os.environ.get('MINUTES', 200))
        def clock(env):
            if env.iteration % 50 == 0: say('tree', env.iteration, [(m, round(v, 5)) for _, m, v, _ in env.evaluation_result_list])
            if time.time() > stop: raise lgb.callback.EarlyStopException(env.iteration, env.evaluation_result_list)
        bst = lgb.train(P, dl, int(os.environ.get('TREES', 2500)), valid_sets=[dv], callbacks=[clock, lgb.early_stopping(60, first_metric_only=False, verbose=False)])
        say('trees', bst.num_trees(), 'best', bst.best_iteration)
        score = lambda Xs: np.concatenate([bst.predict(np.asarray(a)) for a in Xs])
    sv = score(Xv)
    def level(q):     # for each kind, the score that the share q of ordinary programs reaches
        out = []
        for k in range(3):
            o = np.sort(sv[(yv[:, 0] == 0) & (yv[:, 2] == k)]); out.append(float(o[min(len(o) - 1, int(len(o) * (1 - q)))]))
        return np.array(out)
    danger, susp = level(0.0005), level(0.001)
    b = raw[:12] + struct.pack('<6d', *[x for l in zip(danger, susp) for x in l]) + raw[60:] if OLD else pack(bst, list(zip(danger, susp))); open(f'{OUT}/file-model.bin', 'wb').write(b)
    say('model', len(b) >> 10, 'KB', 'danger', danger.round(5).tolist(), 'suspicious', susp.round(5).tolist())
    assert lib.horus_load(b, len(b)) == 1, 'the app refuses this model'
    Xt, yt, kt, ft = load('test'); st = score(Xt)
    a = np.concatenate([np.asarray(x[:40]) for x in Xt]); a = np.ascontiguousarray(a); own = np.array([lib.horus_score(r.ctypes.data) for r in a])
    say('the app gives the same result on', len(a), 'files, largest difference', float(np.abs(own - score([a])).max()))
    Xh, yh, _, _ = load('hard'); sh = score(Xh)
    for q in (0.0005, 0.001, 0.0025, 0.005, 0.01):
        v = level(q); t = v[yt[:, 2]]; th = v[yh[:, 2]]
        for k in ('ALL', 'Win32', 'Win64', '.NET'):
            o = np.ones(len(yt), bool) if k == 'ALL' else kt == k
            m, g = o & (yt[:, 0] == 1), o & (yt[:, 0] == 0)
            say(f'RESULT aim {q:.2%}', k, 'malware', pct((st >= t)[m].sum(), m.sum()), '| ordinary', pct((st >= t)[g].sum(), g.sum()), '| ordinary unsigned', pct((st >= t)[g & (yt[:, 1] == 0)].sum(), (g & (yt[:, 1] == 0)).sum()),
                *(['| hard', pct((sh >= th).sum(), len(sh))] if k == 'ALL' else []))
    if clean:
        Xc, ids, names = clean; sc = score([Xc]); mach = Xc[:, MACHINE]; kc = np.where(Xc[:, NETDIR] > 0, 2, np.where((mach == 2) | (mach == 3), 1, 0))
        for q in (0.0005, 0.001, 0.0025, 0.005, 0.01):
            v = level(q); hit = sc >= v[kc]; top = np.array([n[0] == '(' for n in names])
            say(f'REAL aim {q:.2%}', 'files', pct(hit.sum(), len(hit)), '| packages', pct(len(set(ids[hit])), len(set(ids))), '| what people download', pct(hit[top].sum(), top.sum()))
        for i in np.argsort(-sc)[:60]: say('FLAGGED', round(float(sc[i]), 4), 'danger' if sc[i] >= danger[kc[i]] else 'suspicious' if sc[i] >= susp[kc[i]] else 'clean', ids[i], names[i])
    seen = st >= susp[yt[:, 2]]
    c = collections.Counter(ft[yt[:, 0] == 1])
    for f, n in c.most_common(30): say('FAMILY', f or '(none)', pct(seen[(ft == f) & (yt[:, 0] == 1)].sum(), n))
    for f in ('mimikatz', 'xworm', 'lummastealer', 'asyncrat', 'quasar', 'redline', 'stealc', 'vidar', 'agenttesla', 'lockbit', 'remcos', 'njrat'):
        o = np.array([x.lower() == f for x in ft]) & (yt[:, 0] == 1); say('NAMED', f, pct(seen[o].sum(), o.sum()))
