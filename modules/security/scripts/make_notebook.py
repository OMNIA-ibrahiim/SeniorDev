"""Build a thin Kaggle notebook for one stage, plus kaggle/seniordev_code.zip so the two always match.
The notebook only calls src/seniordev_sec: training code is never copied into it (rule 9)."""
import argparse
import inspect
import json
from pathlib import Path

from build_kaggle_bundle import ROOT, ZIP, build, bundle_hash
from seniordev_sec.config import DATASETS, Recipe     # noqa: E402

# a new stage = one function in context.py + one entry here
STAGES = {
    # stage 1, on the clean data
    'semgrep': {'title': 'RQ stage 1: code + Semgrep', 'data': 'clean', 'arm': 'semgrep', 'names': ('flagged by Semgrep', 'not flagged'),
                'context': "found = context.load_findings(f'{ROOT}/contexts/semgrep.json', df.sample_id)\n"
                           'new_ctx = context.semgrep_context(tok, df, found, R)'},
    # tuning: choices on validation only (docs/TUNING_V2.md)
    'tune_v2': {'kind': 'tune', 'title': 'tuning on v2 (validation only) + baseline v2', 'data': 'v2'},
    # pin: same library versions and GPU as baseline v2, otherwise it is another experiment
    'random_v2': {'kind': 'random', 'title': 'v2, random split (control, 3 seeds)', 'data': 'v2', 'pin': True},
    'semgrep_v2': {'kind': 'semgrep_v2', 'title': 'RQ stage 1 on v2: code + Semgrep vs baseline v2', 'data': 'v2', 'arm': 'semgrep',
                   'names': ('flagged by Semgrep', 'not flagged'), 'pin': True},
    # the final model: the semgrep_v2 setup with seed 1, fixed before training
    'final_model': {'kind': 'final', 'title': 'the final model (v2, code + Semgrep, seed 1), saved for inference', 'data': 'v2',
                    'arm': 'semgrep', 'pin': True},
}
PIN = DATASETS['v2']['baseline']

# written here too, so a changed config.py can't silently train on other data
V2_COUNTS = {'train': [10202, 1284], 'val': [1026, 161], 'test': [1282, 180]}

# ============================== cells of the stage notebooks (semgrep, semgrep_v2) ==============================
INTRO = '''# SeniorDev - @@TITLE@@ (project split, 3 seeds)
**Settings:** Internet **On**, Accelerator **GPU T4 x2**. *Add Input* (two datasets): the data (`@@DATAFILE@@`) and
the code (`seniordev-code`, made from `kaggle/seniordev_code.zip`). Run with **Save Version -> Save & Run All (Commit)**.

Two arms, same samples, same chunks, same seeds, same recipe: `control` (every method gets `semgrep: no finding`) and `@@ARM@@`.
All the code is in `src/seniordev_sec`; this notebook only calls it. It stops before training if the data or the tokens
are not the expected ones (another code version only prints a warning). Nothing is selected on the test.'''

SETUP = '''# ---------- find the code and check its version ----------
!pip -q install transformers@@PINVER@@
import glob, json, os, sys
INPUT, OUT = '/kaggle/input', '/kaggle/working/@@STAGE@@'
CODE_HASH = '@@HASH@@'

@@HASHFN@@
hits = glob.glob(f'{INPUT}/**/seniordev_sec/__init__.py', recursive=True)
assert len(hits) == 1, f'attach the seniordev-code dataset once (Add Input); found: {hits}'
ROOT = os.path.dirname(os.path.dirname(hits[0]))
files = {os.path.relpath(p, ROOT).replace(os.sep, '/'): open(p, 'rb').read()
         for pat in ('seniordev_sec/**/*.py', 'contexts/*.json') for p in glob.glob(f'{ROOT}/{pat}', recursive=True)}
got = bundle_hash(files)
if got != CODE_HASH:
    print(f'WARNING: seniordev-code is another version (hash {got}, this notebook was built with {CODE_HASH}). '
          'Continuing; the outputs record the hash of the code that runs.')
    CODE_HASH = got
sys.path.insert(0, ROOT)
import torch, transformers
import pandas as pd
from transformers import AutoTokenizer
import seniordev_sec
from seniordev_sec import config, context
from seniordev_sec.data import chunking, load, prepare
from seniordev_sec.eval import report
from seniordev_sec.model import train
R = config.Recipe()
print('code', seniordev_sec.__version__, got, '| torch', torch.__version__, '| transformers', transformers.__version__, '| GPU', torch.cuda.is_available())
print(R.to_dict())@@PINCHECK@@'''

PINCHECK = '''
BASE = config.DATASETS['v2']['baseline']        # the versions and GPU of baseline v2: other ones are another experiment
assert (torch.__version__, transformers.__version__) == (BASE['torch'], BASE['transformers']), \\
    f"torch {torch.__version__} / transformers {transformers.__version__}; baseline v2 used {BASE['torch']} / {BASE['transformers']}"
assert torch.cuda.is_available() and BASE['gpu'] in torch.cuda.get_device_name(0), f"use the GPU {BASE['gpu']}, as baseline v2"'''

DATA = '''# ---------- data, chunks, contexts: every check stops the notebook before any GPU time is spent ----------
DS = config.DATASETS['@@DATA@@']
paths = glob.glob(f'{INPUT}/**/{DS["file"]}', recursive=True)
assert paths, f'{DS["file"]} not found: attach the dataset (Add Input)'
tok = AutoTokenizer.from_pretrained(R.model_name)
df = prepare.add_features(load.load_clean(paths[0], DS['counts']), tok)          # load_clean checks the number of methods
splits = prepare.make_splits(df, R)
chunks = chunking.build_all_chunks(tok, splits, R)
fp = chunking.fingerprint(chunks); print('chunks:', fp)
assert fp == DS['chunks'], f'chunks differ (tokenizer version?): expected {DS["chunks"]}'
@@CONTEXT@@
contexts = {'control': context.control_context(tok, df.sample_id), '@@ARM@@': new_ctx}
for c in contexts.values(): context.check_context(c, df, R)
for d in splits: d['has_finding'] = d.sample_id.isin(found)
print('methods with context:', len(found))
print(pd.crosstab(df.split, [df.y.ne('SECURE').map({False: 'secure', True: 'vulnerable'}), df.sample_id.isin(found)]).to_string())
for s in list(found)[:4]: print('  example:', tok.decode(new_ctx[s]))'''

# ============================== cells of the tuning notebook (tune_v2) ==============================
TUNE_INTRO = '''# SeniorDev - @@TITLE@@
**Settings:** Internet **On**, Accelerator **GPU T4 x2**. *Add Input*: the data (`@@DATAFILE@@`), the code (`seniordev-code`, made
from `kaggle/seniordev_code.zip`) and the **output of every earlier session** of this notebook (if any). Set `RUNS` in cell 4,
then **Save Version -> Save & Run All (Commit)**.

Explained in `docs/TUNING_V2.md`. Everything is chosen on the **validation PR-AUC**. Every run of A-C also writes its test
probabilities to `sealed/<run>_test.npz`, with no metric and no print; they are opened only after `decision.json` is saved.
**The session that runs D needs the outputs of ALL earlier sessions as Input** (sealed files are not copied between sessions).

| phase | runs | waits for |
|---|---|---|
| A | lr {1e-5, 2e-5, 3e-5} x epochs {4, 6}, seed 1 | - |
| B | best of A + oversample, best of A + source balancing, seed 1 | A |
| C | 2 best of A+B (+ the current config if not among them), seeds 2, 3 | B |
| D | the winner, seeds 1-3, scored on the test from its sealed files (a missing seed is trained) = baseline v2 | the decision (C) |

About 45 min per run on a T4 (4 epochs about 30, oversample about 60). Results are saved after every run; a new session picks
up the saved ones from its Input and only does what is left.'''

TUNE_DATA = '''# ---------- data v2: every check stops the notebook before any GPU time is spent ----------
from seniordev_sec.model import tune
DS = config.DATASETS['@@DATA@@']
V2_COUNTS = @@COUNTS@@
assert DS['counts'] == V2_COUNTS, f"config.py has other counts: {DS['counts']}, expected {V2_COUNTS}"
paths = glob.glob(f'{INPUT}/**/{DS["file"]}', recursive=True)
assert paths, f'{DS["file"]} not found: attach the v2 dataset (Add Input)'
tok = AutoTokenizer.from_pretrained(R.model_name)
df = prepare.add_features(load.load_clean(paths[0], V2_COUNTS), tok)          # load_clean stops if the counts differ
got = {sp: [int((df.split == sp).sum()), int(((df.split == sp) & (df.y != 'SECURE')).sum())] for sp in ('train', 'val', 'test')}
assert got == V2_COUNTS, f'counts {got}, expected {V2_COUNTS}'
splits = prepare.make_splits(df, R)
chunks = chunking.build_all_chunks(tok, splits, R)
fp = chunking.fingerprint(chunks); print('chunks:', fp)
assert fp == DS['chunks'], f'chunks differ (tokenizer version?): expected {DS["chunks"]}'
for d in splits[1:]: d['has_finding'] = False                 # no context stage here: every method is "no finding"
ctx = context.control_context(tok, df.sample_id)
context.check_context(ctx, df, R)
print('data v2 ok:', got)'''

TUNE_RUNS = '''# ---------- which runs THIS session does ----------
# phases 'A', 'B', 'C', 'D' and/or run names such as 'lr2e-05_ep4_s1'. A phase that waits for another one is skipped.
RUNS = ['A']
os.makedirs(OUT, exist_ok=True)
done = tune.load_done([INPUT, OUT], OUT)                     # runs saved by earlier sessions (attached as Input)
print(tune.status(done, RUNS, [OUT, INPUT]))'''

TUNE_RUN = '''# ---------- train: one run at a time, saved at once (npz + tune_runs.csv + tune_epochs.csv) ----------
while (rid := tune.next_run(RUNS, done)) is not None:
    print('\\n==== run', rid, '====', flush=True)
    done = tune.run(rid, done, df, splits, chunks, ctx, tok, R, OUT, [INPUT])
print(tune.status(done, RUNS, [OUT, INPUT]))'''

TUNE_SUMMARY = '''# ---------- validation table and decision; the test table only after phase D ----------
tune.summary(done, OUT)
print(f'\\nsaved in {OUT}: tune_runs.csv, tune_epochs.csv, decision.json, the npz of every run, baseline_v2/')'''

V2_INTRO = '''# SeniorDev - @@TITLE@@
**Settings:** Internet **On**, Accelerator **GPU T4 x2** (one GPU is used). The notebook stops on another GPU or other versions
than those of baseline v2: torch @@TORCH@@, transformers @@TF@@ (if Kaggle has another torch, pin the environment of the
tuning notebook). *Add Input*: the data (`final_dataset_v2.jsonl`), the code (`seniordev-code`, made from
`kaggle/seniordev_code.zip`) and @@BASEINPUT@@. Run with **Save Version -> Save & Run All (Commit)**: 3 runs, about 2.5 hours;
`runs.csv`, `epochs.csv` and the npz are saved after every run.

@@ABOUT@@ All the code is in `src/seniordev_sec`; this notebook only calls it. Nothing is selected on the test.'''

V2_LOAD = '''DS = config.DATASETS['v2']
paths = glob.glob(f'{INPUT}/**/{DS["file"]}', recursive=True)
assert paths, f'{DS["file"]} not found: attach the v2 dataset (Add Input)'
tok = AutoTokenizer.from_pretrained(R.model_name)
df = prepare.add_features(load.load_clean(paths[0], DS['counts']), tok)          # load_clean stops if the counts differ'''

# ============================== cells of the random-split notebook (random_v2) ==============================
RANDOM_DATA = '''# ---------- data v2, RANDOM split: every check stops the notebook before any GPU time is spent ----------
from seniordev_sec import preprocessing
from seniordev_sec.eval import baseline
''' + V2_LOAD + '''
RS = DS['random']
got = preprocessing.class_table(df, RS['col'])
T = pd.DataFrame(got, index=config.LABELS).T
T['total'], T['vulnerable'] = T.sum(1), T.sum(1) - T.SECURE
print(f"{RS['col']}: methods per class"); print(T.to_string())
assert got == RS['classes'], f"{RS['col']} differs from config: {got}"
n = preprocessing.pairs_across(df, RS['col'])
print(f"pairs (vulnerable + fixed) with methods in both train and test: {n} (project split: {preprocessing.pairs_across(df, 'split')})")
assert n == RS['pairs_train_test'], f"expected {RS['pairs_train_test']} pairs across train and test"
splits = prepare.make_splits(df, R, col=RS['col'])                               # steps 4-5 on the random train split
chunks = chunking.build_all_chunks(tok, splits, R)
fp = chunking.fingerprint(chunks); print('chunks:', fp)
assert fp == RS['chunks'], f"chunks differ (tokenizer version?): expected {RS['chunks']}"
for d in splits: d['has_finding'] = False                     # no context stage: every method is "no finding"
contexts = {'control': context.control_context(tok, df.sample_id)}
for c in contexts.values(): context.check_context(c, df, R)
print('random split ok, after step 4:', {k: [len(d), int((d.y != 'SECURE').sum())] for k, d in zip(('train', 'val', 'test'), splits)})'''

SEMGREP_V2_DATA = '''# ---------- data v2, Semgrep findings moved to the v2 lines, baseline v2: every check stops before any GPU time ----------
from seniordev_sec.eval import baseline
''' + V2_LOAD + '''
splits = prepare.make_splits(df, R)
chunks = chunking.build_all_chunks(tok, splits, R)
fp = chunking.fingerprint(chunks); print('chunks:', fp)
assert fp == DS['chunks'], f"chunks differ (tokenizer version?): expected {DS['chunks']}"
found, st = context.move_findings(context.load_findings(f'{ROOT}/contexts/semgrep.json'), df)
print('Semgrep findings of stage 1 (lines of the clean code) moved to the v2 lines with orig_lines:')
print(f"  moved {st['moved']} | lost {st['lost']} {st['lost_by_line']} (their line is a comment, an annotation or blank, removed in v2)")
print(f"  not in v2 (broken methods removed): {st['methods_not_in_data']} methods, {st['findings_not_in_data']} findings")
print(f"  moved, and the line only lost a trailing comment: {st['line_text_changed']} | methods with a finding: {st['flagged_methods']}")
assert {k: st[k] for k in DS['semgrep']} == DS['semgrep'], f"other findings than expected {DS['semgrep']}"
for d in splits: d['has_finding'] = d.sample_id.isin(found)
contexts = {'@@ARM@@': context.semgrep_context(tok, df, found, R)}
for c in contexts.values(): context.check_context(c, df, R)
print(pd.crosstab(df.split, [df.y.ne('SECURE').map({False: 'secure', True: 'vulnerable'}), df.sample_id.isin(found)]).to_string())
for s in list(found)[:4]: print('  example:', tok.decode(contexts['@@ARM@@'][s]))
# the control = baseline v2: right config, 3 seeds, same methods in the same order, saved metrics = its probabilities
base_runs, base_probs, base_dir = baseline.load([INPUT], splits, R)
print('baseline v2 (control) read from', base_dir)'''

TRAIN1 = '''# ---------- 3 seeds x 1 arm; runs.csv, epochs.csv and the npz are saved after every run ----------
runs, probs = train.run_all(contexts, splits, chunks, tok, R, OUT)'''

RANDOM_RESULT = '''# ---------- results: random split, next to the project split (baseline v2) if its output is attached ----------
print(report.headline(runs).to_string(index=False), '\\n')
try:
    bdir = baseline.find([INPUT]); baseline.check_recipe(bdir, R)
    T = report.unpaired(pd.read_csv(f'{bdir}/runs.csv').to_dict('records'), runs, 'project split (baseline v2)', 'random split')
    T.to_csv(f'{OUT}/random_vs_project.csv', index=False); print(T.to_string(index=False))
    print('\\nNot a paired comparison (the test sets differ): it shows how much the random split inflates the numbers.')
except AssertionError as e:
    print('baseline v2 not attached: the comparison table is skipped |', e)
json.dump({'code_hash': CODE_HASH, 'recipe': R.to_dict(), 'split': RS['col'], 'torch': torch.__version__,
           'transformers': transformers.__version__, 'gpu': torch.cuda.get_device_name(0), 'runs': runs},
          open(f'{OUT}/run_info.json', 'w'), indent=1, default=float)
print(f'\\nsaved in {OUT}: runs.csv, epochs.csv, random_vs_project.csv, run_info.json and the val/test probabilities of every run')'''

SEMGREP_V2_RESULT = '''# ---------- results: semgrep v2 against baseline v2 (same samples, same seeds), as in stage 1 ----------
all_runs = base_runs + runs
probs.update(base_probs)
pd.DataFrame(all_runs).to_csv(f'{OUT}/runs_with_baseline.csv', index=False)
print(report.headline(all_runs).to_string(index=False), '\\n')
T = report.compare(all_runs, 'control', '@@ARM@@'); T.to_csv(f'{OUT}/table.csv', index=False); print(T.to_string(index=False))
print('\\nJudged only on (decided before training):', config.MAIN_METRICS, '\\n')
G = report.by_finding(probs, splits[2], ('control', '@@ARM@@'), R.seeds, @@NAMES@@); G.to_csv(f'{OUT}/by_finding.csv', index=False); print(G.to_string(index=False))
json.dump({'code_hash': CODE_HASH, 'recipe': R.to_dict(), 'baseline': base_dir, 'findings': st, 'torch': torch.__version__,
           'transformers': transformers.__version__, 'gpu': torch.cuda.get_device_name(0), 'runs': all_runs},
          open(f'{OUT}/run_info.json', 'w'), indent=1, default=float)
print(f'\\nsaved in {OUT}: table.csv, by_finding.csv, runs.csv (semgrep), runs_with_baseline.csv, epochs.csv, run_info.json, npz')'''

# ============================== cells of the final-model notebook (final_model) ==============================
FINAL_INTRO = '''# SeniorDev - @@TITLE@@
**Settings:** Internet **On**, Accelerator **GPU T4 x2**, as semgrep_v2 and baseline v2 (Kaggle's only T4 choice; the code uses one
GPU, `cuda:0`, with no DataParallel). The notebook stops on another GPU or other versions than torch @@TORCH@@ /
transformers @@TF@@. *Add Input*: the data (`final_dataset_v2.jsonl`), the code (`seniordev-code`, made from
`kaggle/seniordev_code.zip`) and, optional, the output of the semgrep_v2 notebook (to compare the same seed).
Run with **Save Version -> Save & Run All (Commit)**: one run, about 1 hour.

One run of the `semgrep` arm of semgrep_v2: same data, split, chunks, findings, context and recipe (lr 1e-5, 6 epochs, average of
the last 3 epochs, class weights, argmax), with **seed @@SEED@@ = the first seed of `config.Recipe.seeds`**, fixed before training.
Validation is only shown; nothing is selected on it or on the test. Output in `final_model/`: `model/` (weights + tokenizer),
`model_card.json`, `metrics.csv`, `epochs.csv`, `semgrep_seed@@SEED@@.npz` and, if semgrep_v2 is attached, `compare_semgrep_v2.csv`.'''

FINAL_DATA = '''import hashlib
GPU = {'name': torch.cuda.get_device_name(0), 'count': torch.cuda.device_count()}
assert GPU['count'] == 2, f"Accelerator GPU T4 x2, as semgrep_v2 (found {GPU})"
''' + SEMGREP_V2_DATA[:SEMGREP_V2_DATA.index('# the control = baseline v2')] + '''h = hashlib.sha256()
with open(paths[0], 'rb') as fh:
    for b in iter(lambda: fh.read(1 << 20), b''): h.update(b)
DATA_SHA = h.hexdigest()
assert DATA_SHA == DS['sha256'], f"{DS['file']} is another file: sha256 {DATA_SHA}, expected {DS['sha256']}"
print('data file sha256 ok:', DATA_SHA[:16], '| GPU', GPU)'''

FINAL_TRAIN = '''# ---------- one run: the semgrep arm, the first seed of config (fixed before training); model saved after the last epoch ----------
import time
import numpy as np
from seniordev_sec.eval.metrics import evaluate
SEED = R.seeds[0]
assert SEED == @@SEED@@, 'the final model uses the first seed of config.Recipe.seeds, decided before training'
MODEL_DIR = f'{OUT}/model'
os.makedirs(OUT, exist_ok=True)
t0 = time.time()
res, log, P_test = train.run_one('@@ARM@@', SEED, splits, chunks, contexts['@@ARM@@'], tok, R, OUT, save_model=MODEL_DIR)
MINUTES = (time.time() - t0) / 60
tok.save_pretrained(MODEL_DIR)
with np.load(f'{OUT}/@@ARM@@_seed{SEED}.npz') as z:
    P_val = z['P_val']
val = {f'val_{k}': v for k, v in evaluate(P_val, splits[1]).items()}           # shown only, nothing is chosen with it
pd.DataFrame([{**res, **val}]).to_csv(f'{OUT}/metrics.csv', index=False)
pd.DataFrame(log).to_csv(f'{OUT}/epochs.csv', index=False)
print(f"test: PR-AUC {res['pr_auc']:.3f} | F1 {res['binary_f1']:.3f} | precision {res['binary_precision']:.3f} | "
      f"recall {res['binary_recall']:.3f} | FPR {res['fpr_secure']:.3f} | pair {res['pair_acc']:.3f} | {MINUTES:.0f} min")
print('saved:', sorted(os.listdir(MODEL_DIR)))'''

FINAL_COMPARE = '''# ---------- the same seed in semgrep_v2 (optional input): should be the same run ----------
hits = [h for h in glob.glob(f'{INPUT}/**/semgrep_v2/runs.csv', recursive=True)]
COMPARE = None
if not hits:
    print('semgrep_v2 output not attached: comparison skipped (attach it and run again, or compare after download)')
else:
    assert len(hits) == 1, f'attach one semgrep_v2 output: {hits}'
    SDIR = os.path.dirname(hits[0])
    other = pd.read_csv(hits[0])
    other = other[(other.arm == '@@ARM@@') & (other.seed == SEED)].iloc[0].to_dict()
    info = json.load(open(f'{SDIR}/run_info.json'))
    with np.load(f'{SDIR}/@@ARM@@_seed{SEED}.npz') as z:
        P_other, sid = z['P_test'], z['sid_test']
    assert list(sid) == list(splits[2].sample_id), 'semgrep_v2 scored other test methods'
    T, COMPARE = report.same_seed(res, P_test, other, P_other, splits[2])
    setup = {'recipe': json.loads(json.dumps(R.to_dict())) == info['recipe'], 'findings': info['findings'] == st,
             'torch': info['torch'] == torch.__version__, 'transformers': info['transformers'] == transformers.__version__,
             'gpu': info['gpu'] == GPU['name']}
    COMPARE.update(same_setup=setup, semgrep_v2_code_hash=info['code_hash'])
    T.to_csv(f'{OUT}/compare_semgrep_v2.csv', index=False); print(T.to_string(index=False))
    print('same setup:', setup, '| code hash', CODE_HASH, 'vs', info['code_hash'], '(differs: only save_model and new helpers were added)')
    print(f"methods whose argmax changed: {COMPARE['argmax_changed']} | secure/vulnerable changed: "
          f"{COMPARE['secure_vs_vulnerable_changed']} ({COMPARE['of_them_vulnerable']} vulnerable) | largest probability change: "
          f"{COMPARE['max_prob_diff']:.3f}")
    if abs(COMPARE['f1_diff']) > 0.01:
        why = ('the setup is the same, so the likely cause is GPU non-determinism (cuBLAS, atomic adds, fp16) growing over 6 epochs'
               if all(setup.values()) else f"the setup differs: {[k for k, v in setup.items() if not v]}")
        print(f"F1 differs by more than 0.01 ({COMPARE['f1_diff']:+.3f}): {why}")
    else:
        print(f"F1 within 0.01 of semgrep_v2 seed {SEED} ({COMPARE['f1_diff']:+.3f})")'''

FINAL_CARD = '''# ---------- model_card.json: everything inference needs to rebuild the input exactly ----------
from seniordev_sec import preprocessing
card = {
    'model': 'final_model/model (AutoModelForSequenceClassification + AutoTokenizer, from_pretrained)',
    'base_model': R.model_name, 'arm': '@@ARM@@', 'seed': SEED, 'seed_rule': 'first seed of config.Recipe.seeds, fixed before training',
    'recipe': R.to_dict(), 'code_hash': CODE_HASH, 'code_version': seniordev_sec.__version__,
    'data_file': DS['file'], 'data_sha256': DATA_SHA, 'counts': DS['counts'], 'chunks': fp, 'split': 'split (project split)',
    'labels': dict(enumerate(config.LABELS)),
    'decision': 'argmax over the 5 classes of the method; a method = the chunk with the lowest P(SECURE)',
    'input': {'layout': '<s> context </s></s> code chunk </s> (tokenizer cls / sep ids), no padding inside, attention mask',
              'max_len': R.max_len, 'context_tokens': R.ctx_budget, 'code_window': R.window, 'overlap': R.overlap,
              'stride': R.stride, 'chunks_at_prediction': 'all (max_secure_chunks is for training only)',
              'chunking': 'seniordev_sec.data.chunking.chunk_method(tok, code, [], window, stride)'},
    'context': context.context_format(R),
    'code_before_model': {'normalise': 'seniordev_sec.preprocessing.normalise_code(raw method)[0] (comments, non-security '
                                       'annotations, blank lines and shared indentation removed; docs/PREPROCESSING.md)',
                          'semgrep_on': 'the raw method (before normalise_code)',
                          'finding_lines': 'raw line -> v2 line with orig_lines = normalise_code(raw)[2] (context.move_findings); '
                                           'a finding on a removed line is dropped'},
    'semgrep': {**config.SEMGREP, 'findings_used': DS['semgrep']},
    'torch': torch.__version__, 'transformers': transformers.__version__, 'gpu': GPU,
    'trained_on': time.strftime('%Y-%m-%d'), 'minutes': round(MINUTES, 1),
    'test': {k: res[k] for k in ('pr_auc', 'binary_f1', 'binary_precision', 'binary_recall', 'fpr_secure', 'pair_acc', 'macro_f1')},
    'val': {k: val[f'val_{k}'] for k in ('pr_auc', 'binary_f1')},
    'compare_semgrep_v2': COMPARE,
}
json.dump(card, open(f'{OUT}/model_card.json', 'w'), indent=1, default=float)
print(json.dumps({k: card[k] for k in ('seed', 'labels', 'input', 'context')}, indent=1, default=str))
print(f'\\nsaved in {OUT}: model/, model_card.json, metrics.csv, epochs.csv, @@ARM@@_seed{SEED}.npz' +
      (', compare_semgrep_v2.csv' if COMPARE else '') + ' - download the whole folder')'''

# ============================== training and results cells of the stage notebooks ==============================
TRAIN = '''# ---------- 3 seeds x 2 arms; results are saved after every run ----------
runs, probs = train.run_all(contexts, splits, chunks, tok, R, OUT)'''

RESULT = '''# ---------- results ----------
print(report.headline(runs).to_string(index=False), '\\n')
T = report.compare(runs, 'control', '@@ARM@@'); T.to_csv(f'{OUT}/table.csv', index=False); print(T.to_string(index=False))
print('\\nJudged only on (decided before training):', config.MAIN_METRICS, '\\n')
G = report.by_finding(probs, splits[2], ('control', '@@ARM@@'), R.seeds, @@NAMES@@); G.to_csv(f'{OUT}/by_finding.csv', index=False); print(G.to_string(index=False))
json.dump({'code_hash': CODE_HASH, 'recipe': R.to_dict(), 'torch': torch.__version__, 'transformers': transformers.__version__, 'runs': runs},
          open(f'{OUT}/run_info.json', 'w'), indent=1, default=float)
print(f'\\nsaved in {OUT}: table.csv, by_finding.csv, runs.csv, epochs.csv, run_info.json and the val/test probabilities of every run')'''


# ============================== build: fill the cells and write kaggle/<notebook>.ipynb ==============================
def make(stage, dst_dir=ZIP.parent, zip_path=ZIP):
    cfg = STAGES[stage]
    digest, _ = build(zip_path)
    pin = cfg.get('pin', False)
    about = {'random': 'The `control` of baseline v2 (same recipe, same context `semgrep: no finding`), trained and tested on the '
                       '**random split** (column `split_random`): methods of the same project, and 114 vulnerable/fixed pairs, are on '
                       'both sides of train and test. It measures how much a random split inflates the numbers; the test sets differ, '
                       'so it is not a paired comparison.',
             'semgrep_v2': 'Only the `semgrep` arm is trained (seeds 1-3); the `control` is baseline v2 (the tuning, phase D), read '
                           'from its output with every check. The Semgrep findings of stage 1 are moved to the v2 lines with `orig_lines`.'}
    base_input = {'random': 'for the last table, the output of the tuning session of phase D (`baseline_v2/`)',
                  'semgrep_v2': 'the output of the tuning session of phase D (`baseline_v2/`, required)'}
    fill = {'@@PINVER@@': f"=={PIN['transformers']}" if pin else '', '@@PINCHECK@@': PINCHECK if pin else '',
            '@@TORCH@@': PIN['torch'], '@@TF@@': PIN['transformers'], '@@ABOUT@@': about.get(cfg.get('kind'), ''),
            '@@BASEINPUT@@': base_input.get(cfg.get('kind'), ''), '@@COUNTS@@': repr(V2_COUNTS), '@@DATA@@': cfg['data'], '@@DATAFILE@@': DATASETS[cfg['data']]['file'], '@@TITLE@@': cfg['title'], '@@ARM@@': cfg.get('arm', ''), '@@STAGE@@': stage, '@@HASH@@': digest,
            '@@SEED@@': str(Recipe().seeds[0]), '@@CONTEXT@@': cfg.get('context', ''), '@@NAMES@@': repr(cfg.get('names')), '@@HASHFN@@': inspect.getsource(bundle_hash)}
    if cfg.get('kind') == 'random':
        parts = [('markdown', V2_INTRO), ('code', SETUP), ('code', RANDOM_DATA), ('code', TRAIN1), ('code', RANDOM_RESULT)]
    elif cfg.get('kind') == 'semgrep_v2':
        parts = [('markdown', V2_INTRO), ('code', SETUP), ('code', SEMGREP_V2_DATA), ('code', TRAIN1), ('code', SEMGREP_V2_RESULT)]
    elif cfg.get('kind') == 'final':
        parts = [('markdown', FINAL_INTRO), ('code', SETUP), ('code', FINAL_DATA), ('code', FINAL_TRAIN), ('code', FINAL_COMPARE),
                 ('code', FINAL_CARD)]
    elif cfg.get('kind') == 'tune':
        parts = [('markdown', TUNE_INTRO), ('code', SETUP), ('code', TUNE_DATA), ('code', TUNE_RUNS), ('code', TUNE_RUN),
                 ('code', TUNE_SUMMARY)]
    else:
        parts = [('markdown', INTRO), ('code', SETUP), ('code', DATA), ('code', TRAIN), ('code', RESULT)]
    cells = []
    for i, (kind, text) in enumerate(parts):
        for a, b in fill.items():
            text = text.replace(a, b)
        assert '@@' not in text
        c = {'cell_type': kind, 'id': f'cell{i}', 'metadata': {}, 'source': text.splitlines(keepends=True)}
        if kind == 'code':
            c.update(execution_count=None, outputs=[])
        cells.append(c)
    nb = {'cells': cells, 'metadata': {'kernelspec': {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'},
                                       'language_info': {'name': 'python'}}, 'nbformat': 4, 'nbformat_minor': 5}
    dst = Path(dst_dir) / f'seniordev_{stage}.ipynb'
    dst.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding='utf-8', newline='\n')
    return dst, digest


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--stage', required=True, choices=sorted(STAGES))
    dst, digest = make(ap.parse_args().stage)
    print(f'wrote {dst}\nwrote {ZIP} | code hash {digest}')
