"""Build kaggle/seniordev_jvb_graphcodebert.ipynb: the published JavaVulBench checkpoint on our val/test,
with their input format and their 0.5 threshold, next to baseline v2. It does not need seniordev-code."""
import base64
import gzip
import inspect
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'src'))
import jvb_eval                                         # noqa: E402
from seniordev_sec.config import DATASETS               # noqa: E402

DS = DATASETS['v2']
OVERLAP = ROOT / 'kaggle' / 'jvb_overlap_project.json'
# byte offsets inside the Zenodo tar, so the notebook reads only the files it needs (it checks them again)
ZENODO = 'https://zenodo.org/api/records/20110174/files/javavulbench-full.tar/content'
PREFIX = 'javavulbench/results/checkpoints/graphcodebert__project/best/'
FILES = {'config.json': (31124547072, 777), 'model.safetensors': (31124549632, 498612800),
         'tokenizer.json': (31623164416, 3558907), 'tokenizer_config.json': (31626724864, 375)}

INTRO = '''# SeniorDev - A2: the JavaVulBench GraphCodeBERT (project split) on our val/test, next to baseline v2
**Settings:** Internet **On**, Accelerator **GPU T4 x2** (a CPU also works, slowly). *Add Input*: the v2 data (`final_dataset_v2.jsonl`) and,
for the baseline columns, the output of the tuning session of phase D (`baseline_v2/`). Run with **Save Version -> Save & Run All (Commit)**.

Their model **as published** (Zenodo 10.5281/zenodo.20110174, `graphcodebert__project`, fine-tuned by them on THEIR project-split train): no training,
no tuning, nothing chosen on our data. Their input: the raw method text (`code_raw`), 512 tokens, truncated. Their decision: `P(vulnerable) >= 0.5`
(binary: vulnerable against everything else). Our baseline v2 is the 5-class `control` model, argmax; its binary decision is "class is not SECURE",
its score is `1 - P(SECURE)`; mean of seeds 1-3. Same methods in every row.

Three levels, because our val/test contain methods their model was trained on (A1):
1. **all** methods; 2. **no exact overlap**: without methods whose code (comments and whitespace removed) is in their train;
3. **strict**: also without any method whose project OR CVE is in their train. Level 3 is the one to trust.
Accuracy is never reported.'''

SETUP = '''import base64, glob, gzip, hashlib, json, os, time
import numpy as np, pandas as pd, requests, torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer
INPUT, OUT = '/kaggle/input', '/kaggle/working/jvb_a2'
os.makedirs(OUT, exist_ok=True)
DATAFILE, SHA, COUNTS = '@@DATAFILE@@', '@@SHA@@', @@COUNTS@@
paths = glob.glob(f'{INPUT}/**/{DATAFILE}', recursive=True)
assert len(paths) == 1, f'attach the v2 data (Add Input); found {paths}'
assert hashlib.sha256(open(paths[0], 'rb').read()).hexdigest() == SHA, 'final_dataset_v2.jsonl is not the expected file'
df = pd.read_json(paths[0], lines=True, dtype={'sample_id': str})
df = df[df.split.isin(['val', 'test'])].reset_index(drop=True)
got = {s: [int((df.split == s).sum()), int(((df.split == s) & (df.cls != 'SECURE')).sum())] for s in ('val', 'test')}
assert got == {k: COUNTS[k] for k in ('val', 'test')}, f'counts {got}'     # rule 6: stop if the counts differ
df['y'] = (df.cls != 'SECURE').astype(int)
OV = json.loads(gzip.decompress(base64.b64decode('@@OVERLAP@@')))           # A1: sample_id -> [exact code, project, CVE] in THEIR train
ov = np.array([OV[s] for s in df.sample_id])
assert len(OV) == len(df)
df['exact'], df['proj'], df['cve'] = ov[:, 0] == 1, ov[:, 1] == 1, ov[:, 2] == 1
print(got, '| overlap: exact', int(df.exact.sum()), 'project', int(df.proj.sum()), 'CVE', int(df.cve.sum()))
@@HASHCHECK@@'''

FETCH = '''# ---------- the checkpoint, straight from Zenodo (only these 4 files, ~0.5 GB; HTTP range requests on the big tar) ----------
URL, PREFIX = '@@URL@@', '@@PREFIX@@'
FILES = @@FILES@@                                 # name -> (offset of its tar header, size)
CK = '/kaggle/working/jvb_graphcodebert_project'
os.makedirs(CK, exist_ok=True)

def get(a, b):
    for i in range(8):
        r = requests.get(URL, headers={'Range': f'bytes={a}-{b}'}, timeout=300)
        if r.status_code == 206 and len(r.content) == b - a + 1:
            return r.content
        print('zenodo said', r.status_code, '- waiting'); time.sleep(20 * (i + 1))
    raise RuntimeError('Zenodo did not answer')

for name, (off, size) in FILES.items():
    h = get(off, off + 511)
    assert h[:len(PREFIX + name)] == (PREFIX + name).encode() and h[len(PREFIX + name)] == 0, f'{name}: wrong tar header'
    assert int(h[124:135].split(b'\\0')[0].strip(), 8) == size, f'{name}: wrong size'
    with open(f'{CK}/{name}', 'wb') as f:
        for a in range(off + 512, off + 512 + size, 64 << 20):
            f.write(get(a, min(a + (64 << 20), off + 512 + size) - 1))
    print(name, size)
tok = AutoTokenizer.from_pretrained(CK)
model = AutoModelForSequenceClassification.from_pretrained(CK)
assert model.config.num_labels == 2
dev = 'cuda' if torch.cuda.is_available() else 'cpu'
model.to(dev).eval()
print('their model loaded on', dev)'''

RUN = '''# ---------- their model on our val/test: raw text, 512 tokens (padding to max_length, as their runner), softmax, P(vulnerable) >= 0.5 ----------
text = df.code_raw.where(df.code_raw.notna() & (df.code_raw != ''), df.code).tolist()
P = []
with torch.no_grad():
    for i in range(0, len(text), 32):
        enc = tok(text[i:i + 32], truncation=True, padding='max_length', max_length=512, return_tensors='pt').to(dev)
        P.append(torch.softmax(model(**enc).logits.float(), -1).cpu().numpy()[:, 1])
        if (i // 32) % 20 == 0: print(i, '/', len(text))
df['their_score'] = np.concatenate(P)
df['their_pred'] = (df.their_score >= 0.5).astype(int)
df[['sample_id', 'split', 'their_score', 'their_pred']].to_csv(f'{OUT}/their_predictions.csv', index=False)
print('predicted vulnerable:', int(df.their_pred.sum()), 'of', len(df))'''

REPORT = '''# ---------- the three levels, their model and baseline v2 on exactly the same methods ----------
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score
@@METRICS@@
base = glob.glob(f'{INPUT}/**/baseline_v2/control_seed1.npz', recursive=True)
BASE = {}
if base:
    folder = os.path.dirname(base[0])
    for k in (1, 2, 3):
        with np.load(f'{folder}/control_seed{k}.npz', allow_pickle=False) as z:
            for part in ('val', 'test'):
                sid = [str(s) for s in z[f'sid_{part}']]
                assert sid == df[df.split == part].sample_id.tolist(), f'seed {k} {part}: other methods or order'
                BASE[k, part] = z[f'P_{part}']
else:
    print('baseline_v2/ not attached: only their model is reported (Add Input: the output of the tuning session of phase D)')

LEVELS = [('1 all', lambda d: np.ones(len(d), bool)), ('2 no exact overlap', lambda d: ~d.exact.values),
          ('3 strict (no project/CVE/exact overlap)', lambda d: ~(d.exact.values | d.proj.values | d.cve.values))]
rows = []
for part in ('val', 'test'):
    d = df[df.split == part]
    for lname, f in LEVELS:
        m = f(d)
        s = d[m]
        row = {'part': part, 'level': lname, 'model': 'JavaVulBench GraphCodeBERT (project)',
               **binary_metrics(s.y, s.their_pred, s.their_score)}
        rows.append(row)
        if BASE:
            per = []
            for k in (1, 2, 3):
                Pk = BASE[k, part][m]
                per.append(binary_metrics(s.y, (Pk.argmax(1) != 0).astype(int), 1 - Pk[:, 0]))
            avg = {c: float(np.mean([p[c] for p in per])) for c in ('f1', 'precision', 'recall', 'fpr', 'pr_auc')}
            rows.append({'part': part, 'level': lname, 'model': 'baseline v2 (mean of 3 seeds)', 'n_methods': per[0]['n_methods'],
                         'n_vulnerable': per[0]['n_vulnerable'], **avg})
res = pd.DataFrame(rows)
res.to_csv(f'{OUT}/jvb_a2_results.csv', index=False)
pd.set_option('display.width', 200)
for part in ('test', 'val'):
    print(f'\\n=== {part} ===')
    print(res[res.part == part].drop(columns='part').round(3).to_string(index=False))
t3 = res[(res.part == 'test') & res.level.str.startswith('3')].n_vulnerable.iloc[0]
v3 = res[(res.part == 'val') & res.level.str.startswith('3')].n_vulnerable.iloc[0]
print(f'\\nlevel 3: test has {t3} vulnerable methods, val has {v3}. '
      'Fewer than ~50 vulnerable methods: treat that part as indicative only.')'''


def cell(kind, text, i):
    c = {'cell_type': kind, 'id': f'cell{i}', 'metadata': {}, 'source': text.splitlines(keepends=True)}
    if kind == 'code':
        c.update(execution_count=None, outputs=[])
    return c


def make(dst_dir=ROOT / 'kaggle'):
    ov = base64.b64encode(gzip.compress(OVERLAP.read_bytes(), 9)).decode()
    fill = {'@@DATAFILE@@': DS['file'], '@@SHA@@': DS['sha256'], '@@COUNTS@@': repr({k: v for k, v in DS['counts'].items()}),
            '@@OVERLAP@@': ov, '@@URL@@': ZENODO, '@@PREFIX@@': PREFIX, '@@FILES@@': repr(FILES),
            '@@METRICS@@': inspect.getsource(jvb_eval.binary_metrics), '@@HASHCHECK@@': ''}
    parts = [('markdown', INTRO), ('code', SETUP), ('code', FETCH), ('code', RUN), ('code', REPORT)]
    cells = []
    for i, (kind, text) in enumerate(parts):
        for a, b in fill.items():
            text = text.replace(a, b)
        assert '@@' not in text, text[text.index('@@'):][:40]
        cells.append(cell(kind, text, i))
    nb = {'cells': cells, 'metadata': {'kernelspec': {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'},
                                       'language_info': {'name': 'python'}}, 'nbformat': 4, 'nbformat_minor': 5}
    dst = Path(dst_dir) / 'seniordev_jvb_graphcodebert.ipynb'
    dst.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding='utf-8', newline='\n')
    return dst


if __name__ == '__main__':
    print('wrote', make())
