"""Runs the cells of kaggle/seniordev_jvb_graphcodebert.ipynb on this machine (CPU), on a small sample of val/test, in a fake /kaggle.
Needs the internet and ~0.5 GB (the checkpoint is downloaded once into --cache). Nothing is trained.

python tests/test_jvb_notebook.py --cache <folder>
"""
import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import make_notebook_jvb                                    # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument('--cache', required=True)
ap.add_argument('--per-class', type=int, default=25)
a = ap.parse_args()
Path(a.cache).mkdir(parents=True, exist_ok=True)
nb = json.load(open(make_notebook_jvb.make(Path(a.cache)), encoding='utf-8'))
fake = Path(a.cache) / 'kaggle_input'
fake.mkdir(parents=True, exist_ok=True)
shutil.copy2(ROOT / 'final_dataset_v2.jsonl', fake / 'final_dataset_v2.jsonl')
out = Path(a.cache) / 'out'
ck = Path(a.cache) / 'ck'
cells = [''.join(c['source']) for c in nb['cells'] if c['cell_type'] == 'code']
cells = [c.replace("'/kaggle/input'", repr(str(fake))).replace("'/kaggle/working/jvb_a2'", repr(str(out)))
          .replace("'/kaggle/working/jvb_graphcodebert_project'", repr(str(ck))) for c in cells]
# download only once: skip files that are already complete
cells[1] = cells[1].replace("for name, (off, size) in FILES.items():\n", "for name, (off, size) in FILES.items():\n    if os.path.exists(f'{CK}/{name}') and os.path.getsize(f'{CK}/{name}') == size: continue\n")
g = {'__name__': '__main__'}
exec(cells[0], g)
# small sample (test only): the first cells check the full data, the sample only saves CPU time
g['df'] = g['df'].groupby(['split', 'y']).head(a.per_class).reset_index(drop=True)
exec(cells[1], g)
# fake baseline_v2/ (random probabilities, the same ids): only checks the reading and the table, the numbers mean nothing
import numpy as np
bd = fake / 'baseline_v2'
bd.mkdir(exist_ok=True)
rng = np.random.default_rng(0)
for k in (1, 2, 3):
    z = {}
    for part in ('val', 'test'):
        ids = g['df'][g['df'].split == part].sample_id.astype(str).values
        z[f'sid_{part}'] = np.array(ids, dtype='U')
        z[f'P_{part}'] = rng.dirichlet(np.ones(5), len(ids))
    np.savez(bd / f'control_seed{k}.npz', **z)
exec(cells[2], g)
exec(cells[3], g)
res = g['res']
print(res[['part', 'level', 'model', 'n_methods', 'n_vulnerable']].to_string())
assert (res.model.str.startswith('baseline')).sum() == 6
assert (res.n_methods > 0).all() and set(res.part) == {'val', 'test'}
assert g['df'].their_score.between(0, 1).all()
print('OK')
