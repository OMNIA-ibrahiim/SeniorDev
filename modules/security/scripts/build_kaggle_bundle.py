"""Pack src/seniordev_sec + the Semgrep findings into kaggle/seniordev_code.zip.
Upload it as a new version of the Kaggle dataset `seniordev-code` after every change in src/."""
import json
import sys
import zipfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from seniordev_sec.config import DATASETS                 # noqa: E402
from seniordev_sec.context import findings_from_scan      # noqa: E402

ZIP = ROOT / 'kaggle' / 'seniordev_code.zip'
NOT_TRAINING = ('inference.py',)


def bundle_hash(files):
    """Short hash of the bundle. The notebook runs this same function on what it finds."""
    import hashlib
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(name.encode() + b'\0' + files[name].replace(b'\r\n', b'\n') + b'\0')
    return h.hexdigest()[:16]


def bundle_files():
    src = ROOT / 'src'
    # inference.py is not training code, so it stays out of the bundle
    files = {p.relative_to(src).as_posix(): p.read_bytes() for p in sorted((src / 'seniordev_sec').rglob('*.py'))
             if p.name not in NOT_TRAINING}
    # the findings use the stage-1 line numbers; the v2 notebooks move them with orig_lines
    ids = pd.read_json(ROOT / DATASETS['clean']['file'], lines=True, dtype={'sample_id': str}).sample_id
    found = findings_from_scan(ROOT / 'stage1_semgrep' / 'results' / 'findings.jsonl', ids)
    files['contexts/semgrep.json'] = json.dumps(found, separators=(',', ':')).encode()
    return files


def build(dst=ZIP):
    files = bundle_files()
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return bundle_hash(files), len(files)


if __name__ == '__main__':
    digest, n = build()
    print(f'wrote {ZIP} | {n} files | hash {digest}')
