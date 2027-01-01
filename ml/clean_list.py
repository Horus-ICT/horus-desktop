# The programs people install, from Microsoft's winget list (github.com/microsoft/winget-pkgs, MIT): the newest version of each package
# that is an .exe or a .zip, as tasks for clean_set.py. usage: clean_list.py winget-pkgs out_folder parts how_many
import glob, hashlib, json, os, re, sys
import yaml
root, out, parts, most = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
def key(v): return [int(x) if x.isdigit() else -1 for x in re.split(r'[.\-_+]', v)]
pk = {}
for p in glob.iglob(root + '/manifests/**/*.installer.yaml', recursive=True):
    d = os.path.dirname(p); pid = os.path.basename(p)[:-15]; v = os.path.basename(d)
    if pid not in pk or key(v) > key(pk[pid][0]): pk[pid] = (v, p)
T = []
for pid, (v, p) in pk.items():
    try: m = yaml.load(open(p, encoding='utf-8'), Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    except Exception: continue
    for i in sorted(m.get('Installers') or [], key=lambda i: {'x64': 0, 'x86': 1}.get(i.get('Architecture'), 2)):
        u = str(i.get('InstallerUrl', '')); t = i.get('InstallerType', m.get('InstallerType', ''))
        if t in ('msi', 'wix', 'msix', 'appx', 'msstore', 'pwa', 'font') or not u.startswith('https://') or i.get('Architecture') not in ('x64', 'x86', 'neutral'): continue
        T.append({'id': pid, 'v': v, 'url': u, 'sha': str(i.get('InstallerSha256', '')).lower(), 'type': t}); break
T.sort(key=lambda t: hashlib.sha256(t['id'].encode()).hexdigest())
print('OUT packages', len(pk), 'with an .exe or .zip', len(T), 'taken', min(most, len(T)))
T = T[:most]; os.makedirs(out, exist_ok=True)
for k in range(parts): json.dump(T[k::parts], open(f'{out}/{k}.json', 'w'))
