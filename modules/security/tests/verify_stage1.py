"""Proof that src/seniordev_sec does what the stage-1 notebook did. CPU only, whole dataset, NO training.

The reference is the notebook itself: its cells are executed here, with only the data path, the output folder and the pip line
changed. The training loop is not executed (see `setup_of_run`): the script checks everything that goes into it and comes out of it.

python tests/verify_stage1.py          (a few minutes; needs the graphcodebert tokenizer, 1.4 MB from huggingface.co)
"""
import ast
import contextlib
import dataclasses
import io
import json
import re
import sys
import tempfile
from pathlib import Path

import torch  # first: on Windows torch fails to load after pandas (WinError 1114)
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from seniordev_sec import config, context                                           # noqa: E402
from seniordev_sec.data import chunking, load, prepare                              # noqa: E402
from seniordev_sec.eval import metrics, report                                      # noqa: E402
from seniordev_sec.model import train                                               # noqa: E402

FINAL = ROOT / 'stage1_semgrep' / 'results' / 'final'
NOTEBOOK = ROOT / 'stage1_semgrep' / 'kaggle' / 'seniordev_stage1_semgrep.ipynb'
ARMS, RECIPE = ('control', 'semgrep'), config.Recipe()
CLEAN = config.DATASETS['clean']            # stage 1 was trained on the clean data
ROWS = []


def check(name, ok, detail=''):
    ROWS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'} | {name} | {detail}", flush=True)


# ---------- the reference: the notebook's own cells ----------
def patched(src, changes):
    for old, new in changes:
        assert src.count(old) == 1, f'the notebook changed: {old!r} found {src.count(old)} times'
        src = src.replace(old, new)
    return src


def run_quiet(src, ns):
    with contextlib.redirect_stdout(io.StringIO()):
        exec(src, ns)


def reference(out_dir):
    cells = [''.join(c['source']) for c in json.load(open(NOTEBOOK, encoding='utf-8'))['cells']]
    ns = {}
    run_quiet(patched(cells[1], [("glob.glob('/kaggle/input/**/final_dataset_clean.jsonl', recursive=True)",
                                  repr([str(ROOT / CLEAN['file'])]))]), ns)
    run_quiet(patched(cells[2], [('!pip -q install transformers\n', '')]), ns)
    run_quiet(cells[3], ns)
    run_quiet(cells[4], ns)
    run_quiet(patched(cells[5], [("OUT = '/kaggle/working/stage1'", f'OUT = {str(out_dir)!r}')]), ns)      # defines run(), does not call it
    return ns, cells


# ---------- 1-4: data, weights, chunks, contexts ----------
def check_data(ref):
    tok = ref['tok']
    df = prepare.add_features(load.load_clean(ROOT / CLEAN['file'], CLEAN['counts']), tok)
    splits = prepare.make_splits(df, RECIPE)
    tr = df[df.split == 'train']
    n_triv = int((tr.trivial & (tr.y != 'SECURE')).sum())
    check('1 counts', n_triv == 59 and len(splits[0]) == 10167,
          f'rule 6 counts OK, trivial vulnerable removed from train {n_triv}, train after v2 {len(splits[0])}')
    same = all(list(a.sample_id) == list(b.sample_id) and (a.ntok.values == b.ntok.values).all() and (a.w.values == b.w.values).all()
               and (a.yi.values == b.yi.values).all() for a, b in zip(splits, ref['DATA']['project']))
    w = splits[0].loc[splits[0].y == 'SECURE', 'w']
    check('2 token lengths and weights', same, f'{sum(map(len, splits))} methods exactly equal; secure weight min {w.min():.4f} max {w.max():.4f}')

    chunks = chunking.build_all_chunks(tok, splits, RECIPE)
    fp = chunking.fingerprint(chunks)
    check('3 chunks', chunks == ref['CHUNKS'] and fp == CLEAN['chunks'], f"train/val/test {[len(c) for c in chunks]}, same ids, labels, weights; fingerprint {fp}")

    found = context.findings_from_scan(ROOT / 'stage1_semgrep' / 'results' / 'findings.jsonl', df.sample_id)
    ctx = {'control': context.control_context(tok, df.sample_id), 'semgrep': context.semgrep_context(tok, df, found, RECIPE)}
    for c in ctx.values():
        context.check_context(c, df, RECIPE)
    check('4 contexts', ctx == ref['CTX'] and found == ref['FINDINGS'], f'{len(found)} methods with a finding, both arms equal')
    for d in splits:
        d['has_finding'] = d.sample_id.isin(found)
    return tok, df, splits, chunks, ctx


# ---------- 5: what enters the training loop, and the text of the loop ----------
class Stop(Exception):
    pass


class FakeModel:
    """Stands in for GraphCodeBERT: no weights are downloaded."""
    @staticmethod
    def from_pretrained(name, num_labels):
        FakeModel.asked = (name, num_labels)
        return torch.nn.Linear(1, 1)


def setup_of_run(call, put):
    """Run the real function up to the scheduler, then stop: gives its loaders, class weights, optimizer settings and
    random state. No forward, no backward, no training."""
    got = {}

    def scheduler(opt, warmup, total):
        f = sys._getframe(1).f_locals
        got.update(loaders=[f[k] for k in ('dl_tr', 'dl_va', 'dl_te')], w=f['w'], model=FakeModel.asked, steps=(warmup, total),
                   opt=(type(opt).__name__, {k: v for k, v in opt.defaults.items()}), rng=torch.get_rng_state(),
                   rng_np=np.random.get_state()[1].tolist())
        raise Stop
    put('AutoModelForSequenceClassification', FakeModel)
    put('get_linear_schedule_with_warmup', scheduler)
    try:
        call()
    except Stop:
        return got
    raise AssertionError('the scheduler was never reached')


def same_setup(a, b):
    return (torch.equal(a['w'], b['w']) and torch.equal(a['rng'], b['rng'])
            and all(a[k] == b[k] for k in ('model', 'steps', 'opt', 'rng_np')))


def same_batches(a, b):
    n = 0
    for x, y in zip(a, b, strict=True):
        if x[3] != y[3] or not all(torch.equal(x[i], y[i]) for i in (0, 1, 2, 4)):
            return -1
        n += 1
    return n


def check_training_inputs(ref, tok, splits, chunks, ctx, tmp, recipe=RECIPE):
    ok_setup, counts = True, []
    for seed in recipe.seeds:
        for arm in ARMS:
            a = setup_of_run(lambda: ref['run'](arm, seed), ref.__setitem__)
            b = setup_of_run(lambda: train.run_one(arm, seed, splits, chunks, ctx[arm], tok, recipe, tmp), lambda k, v: setattr(train, k, v))
            ok_setup &= same_setup(a, b)
            for i, (x, y) in enumerate(zip(a['loaders'], b['loaders'])):
                if i == 0 or seed == 1:          # val/test batches are not shuffled: the same for every seed
                    counts.append(same_batches(x, y))
    return ok_setup, counts, b


RENAMES = [(r'\bDEV\b', 'dev'), (r'\blast3\b', 'last'), (r'EPOCHS - 3\b', 'EPOCHS - recipe.avg_last'), (r'\bEPOCHS\b', 'recipe.epochs'),
           (r'\bBS\b', 'recipe.batch_size'), (r'\bLR\b', 'recipe.lr'), (r'\bOUT\b', 'out_dir'), (r'weight_decay=0\.01', 'weight_decay=recipe.weight_decay'),
           (r'int\(0\.1 ', 'int(recipe.warmup '), (r"'microsoft/graphcodebert-base'", 'recipe.model_name')]


def loop_statements(src, name):
    """The statements from `model = ...` to `np.savez(...)` of the run function, without comments and layout.
    The tuning branch `if not with_test:` and the final-model branch `if save_model is not None:` of run_one (not in stage 1)
    are left out: tests/verify_loop.py executes them."""
    fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == name)
    tuning = "If(test=UnaryOp(op=Not(), operand=Name(id='with_test'"
    final = "If(test=Compare(left=Name(id='save_model'"
    body = [n for n in fn.body if not ast.dump(n).startswith((tuning, final))]
    dump = [ast.dump(n) for n in body]
    first = next(i for i, n in enumerate(body) if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', '') == 'model')
    last = next(i for i, d in enumerate(dump) if "attr='savez'" in d)
    return dump[first:last + 1]


def check_loop_text(cells):
    nb = cells[5]
    for a, b in RENAMES:
        nb, n = re.subn(a, b, nb)
        assert n, f'rename not found in the notebook: {a}'
    x = loop_statements(nb, 'run')
    y = loop_statements((ROOT / 'src' / 'seniordev_sec' / 'model' / 'train.py').read_text(encoding='utf-8'), 'run_one')
    diff = [i for i, (p, q) in enumerate(zip(x, y)) if p != q]
    check('5c text of the training loop', x == y, f'{len(x)} top-level statements (predict, epochs, loss, avg of last 3, npz) equal after renaming; '
          f'different: {diff or "none"} - compared as text, NOT executed (the branches "if not with_test" and "if save_model" are left out)')


# ---------- 6-7: metrics from the 6 saved npz ----------
def check_metrics(cells, splits):
    _, va, te = splits
    saved, runs, probs, worst = pd.read_csv(FINAL / 'runs.csv'), [], {}, {}
    for r in saved.itertuples():
        z = np.load(FINAL / f'{r.arm}_seed{r.seed}.npz')
        assert (z['sid_val'] == va.sample_id.values).all() and (z['sid_test'] == te.sample_id.values).all()
        probs[r.arm, r.seed] = z['P_test']
        runs.append({'arm': r.arm, 'seed': r.seed, **metrics.evaluate_run(z['P_val'], z['P_test'], va, te)})
    new = pd.DataFrame(runs)
    for c in saved.columns[2:]:
        worst[c] = float((new[c] - saved[c]).abs().max())
    check('6 runs.csv from the 6 npz', list(new.columns) == list(saved.columns) and max(worst.values()) < 1e-12,
          f"{len(worst)} metrics x 6 runs, largest difference {max(worst.values()):.1e}, strat_auc {worst['strat_auc']:.1e}")

    old = next(n for n in ast.parse(cells[7]).body if isinstance(n, ast.Assign) and n.targets[0].id == 'OLD')
    tables = {'table.csv': report.compare(runs, reference=ast.literal_eval(old.value), reference_name='old baseline (old data)'),
              'by_finding.csv': report.by_finding(probs, te)}
    for name, t in tables.items():
        a = t.to_csv(index=False).replace('\r\n', '\n')
        b = (FINAL / name).read_bytes().decode('utf-8').replace('\r\n', '\n')
        check(f'7 {name}', a == b, f'{len(t)} rows, same text' if a == b else 'text differs')
    print(report.headline(runs).to_string(index=False))


# ---------- 8: the checks must fail when something is wrong ----------
def check_sensitivity(ref, tok, df, splits, chunks, ctx, tmp):
    r384 = dataclasses.replace(RECIPE, overlap=60)
    check('8a stride 384 is caught', r384.stride == 384 and chunking.build_chunks(tok, splits[2], False, r384) != ref['CHUNKS'][2])
    cap8 = prepare.make_splits(df, dataclasses.replace(RECIPE, max_weight=8.0))[0]
    check('8b weight cap 8 is caught', not (cap8.w.values == ref['DATA']['project'][0].w.values).all())
    lines = (ROOT / CLEAN['file']).read_bytes().rstrip(b'\n').split(b'\n')
    short = Path(tmp) / 'short.jsonl'
    short.write_bytes(b'\n'.join(lines[:-1]))
    try:
        load.load_clean(short)
        message = ''
    except ValueError as e:
        message = str(e)
    check('8c one missing method is caught', message.startswith('WRONG dataset version'), message)
    a = setup_of_run(lambda: ref['run']('control', 1), ref.__setitem__)
    b = setup_of_run(lambda: train.run_one('control', 1, splits, chunks, ctx['control'], tok, dataclasses.replace(RECIPE, lr=2e-5), tmp),
                     lambda k, v: setattr(train, k, v))
    c = setup_of_run(lambda: train.run_one('control', 1, splits, chunks, ctx['semgrep'], tok, RECIPE, tmp), lambda k, v: setattr(train, k, v))
    check('8d lr 2e-5 is caught', not same_setup(a, b))
    check('8e the wrong context is caught', same_batches(a['loaders'][0], c['loaders'][0]) == -1)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        ref, cells = reference(tmp)
        tok, df, splits, chunks, ctx = check_data(ref)
        check_metrics(cells, splits)
        ok, counts, last = check_training_inputs(ref, tok, splits, chunks, ctx, tmp)
        check('5a setup of the 6 runs', ok, f"class weights {[round(x, 3) for x in last['w'].tolist()]}, warmup/total steps {last['steps']}, "
              f"lr {last['opt'][1]['lr']}, weight decay {last['opt'][1]['weight_decay']}, random state equal")
        check('5b batches', min(counts) > 0, f'{sum(counts)} batches equal (first epoch of the 6 runs + val + test)')
        check_loop_text(cells)
        check_sensitivity(ref, tok, df, splits, chunks, ctx, tmp)
    bad = [r for r in ROWS if not r[1]]
    print(f'\n{len(ROWS) - len(bad)} of {len(ROWS)} checks passed')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
