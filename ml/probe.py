# How big the dataset's parts are, read over the network without downloading them.
import zipfile
from huggingface_hub import HfFileSystem
fs = HfFileSystem()
for f in sorted(fs.ls('datasets/joyce8/EMBER2024', detail=True), key=lambda x: x['name']):
    if f['type'] != 'file': continue
    print('OUT', f['name'].split('/')[-1], f"{f['size']/1e9:.2f} GB", flush=True)
    if f['name'].endswith('.zip') and any(k in f['name'] for k in ('Win32', 'Win64', 'Dot_Net')):
        with fs.open(f['name'], block_size=1 << 20) as h:
            z = zipfile.ZipFile(h).infolist()
            print('OUT    parts', len(z), 'unpacked', f'{sum(i.file_size for i in z)/1e9:.1f} GB', [(i.filename, i.file_size >> 20) for i in z[:3]], [i.filename for i in z[-2:]], flush=True)
