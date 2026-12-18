"""Run the generated tuning notebook (kaggle/seniordev_tune_v2.ipynb) here, WITHOUT training: train.run_one is replaced by
a fake that makes up probabilities. In phases A-C it must get the test only to seal it (seal_test); unsealed test use is
refused unless decision.json is already saved. While the notebook cells run, every opening of a file under sealed/ is
logged, with whether decision.json existed at that moment.

The runs are split over 4 made-up sessions, each with its own output folder and the earlier outputs attached as Input,
two of them stopped in the middle. Checks: the v2 counts are asserted, every run is saved at once, no run is done twice,
phases wait for each other, no sealed file is read before the decision, phase D takes the winner's sealed files and trains
only the seed whose sealed file is missing, and it writes baseline_v2/.

python tests/test_tune_notebook.py          (about 2 minutes, CPU)
"""
import contextlib
import builtins
import io
import json
import shutil
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

import torch  # noqa: F401  first: on Windows torch fails to load after pandas (WinError 1114)
import nbformat
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import make_notebook                                      # noqa: E402

for m in [m for m in sys.modules if m.split('.')[0] == 'seniordev_sec']:
    del sys.modules[m]                                    # the notebook must import the code of the zip, not src/
sys.path.remove(str(ROOT / 'src'))

# made-up quality of each config: the oversample variant of lr2e-05_ep4 must win, and lr2e-05_ep4 is second
STRENGTH = {'lr2e-05_ep4': 1.6, 'lr2e-05_ep4_oversample': 2.2, 'lr2e-05_ep4_srcbal': 0.3}


class Stop(Exception):
    """A session that ends in the middle (time limit)."""


class Fake:
    def __init__(self, out, stop_after=None):
        self.out, self.stop_after, self.calls = Path(out), stop_after, []

    def __call__(self, arm, seed, splits, chunks, ctx, tok, recipe, out_dir, with_test=True, seal_test=None):
        from seniordev_sec.eval.metrics import evaluate, evaluate_run
        if self.stop_after is not None and len(self.calls) == self.stop_after:
            raise Stop()
        tr, va, te = splits
        if with_test:
            assert (self.out / 'decision.json').exists(), 'the test was given to training before the decision'
            assert te is not None and chunks[2] is not None
        else:
            assert seal_test is not None and te is not None and chunks[2] is not None, 'a tuning run must seal the test'
            assert Path(seal_test).parent.name == 'sealed'
        self.calls.append((arm, seed, with_test, recipe.lr, recipe.epochs, recipe.balance, recipe.source_balance, recipe.seeds,
                           sum(c[3] for c in chunks[0] if c[2] == 0), seal_test))
        name = f'lr{recipe.lr:.0e}_ep{recipe.epochs}' + ('_oversample' if recipe.balance == 'oversample' else '') + \
               ('_srcbal' if recipe.source_balance else '')

        def probs(d, part):
            rng = np.random.default_rng(zlib.crc32(f'{name}|{seed}|{part}'.encode()))
            z = rng.normal(size=(len(d), 5)) + (STRENGTH.get(name, 0.8) + 0.05 * seed) * np.eye(5)[d.yi.values]
            return np.exp(z) / np.exp(z).sum(1, keepdims=True)
        Pv = probs(va, 'val')
        log = [{'arm': arm, 'seed': seed, 'epoch': e + 1, 'train_loss': 1.0 / (e + 1), 'val_pr_auc': 0.1 * e} for e in range(recipe.epochs)]
        if not with_test:
            np.savez(f'{out_dir}/{arm}_seed{seed}.npz', P_val=Pv, sid_val=va.sample_id.values.astype(str))
            np.savez(seal_test, P_test=probs(te, 'test'), sid_test=te.sample_id.values.astype(str))
            return {'arm': arm, 'seed': seed, **{f'val_{k}': v for k, v in evaluate(Pv, va).items()}}, log, None
        Pt = probs(te, 'test')
        np.savez(f'{out_dir}/{arm}_seed{seed}.npz', P_val=Pv, sid_val=va.sample_id.values.astype(str), P_test=Pt,
                 sid_test=te.sample_id.values.astype(str))
        return {'arm': arm, 'seed': seed, **evaluate_run(Pv, Pt, va, te)}, log, Pt


SEALED_READS = []                                         # (file, decision.json existed) for every read under sealed/


def spy_on_sealed(out):
    """builtins.open that logs every read of a file under sealed/ (np.load opens files with it)."""
    real = builtins.open

    def spy(file, mode='r', *a, **k):
        if 'sealed' in Path(str(file)).parts and not any(c in mode for c in 'wax+'):
            SEALED_READS.append((Path(str(file)).name, (Path(out) / 'decision.json').exists()))
        return real(file, mode, *a, **k)
    return real, spy


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        path, _ = make_notebook.make('tune_v2', tmp, tmp / 'code.zip')
        nbformat.validate(nbformat.read(path, as_version=4))
        code = tmp / 'code'
        with zipfile.ZipFile(tmp / 'code.zip') as z:
            z.extractall(code)
        cells = [''.join(c['source']) for c in json.loads(path.read_text(encoding='utf-8'))['cells']]
        assert len(cells) == 6 and "RUNS = ['A']" in cells[3]

        def setup_cell(inp, out):
            s = cells[1]
            for a, b in [('!pip -q install transformers\n', ''), ("'/kaggle/input', '/kaggle/working/tune_v2'", f'{inp.as_posix()!r}, {out.as_posix()!r}')]:
                assert s.count(a) == 1, a
                s = s.replace(a, b)
            return s

        def session(k, runs, stop_after=None):
            """A new Kaggle session: its own Input (the code, the data, the outputs of the earlier sessions) and output."""
            inp, out = tmp / f'in{k}', tmp / f'out{k}'
            (inp / 'v2').mkdir(parents=True)
            shutil.copytree(code, inp / 'seniordev-code')
            for j in range(1, k):
                shutil.copytree(tmp / f'out{j}', inp / f'session{j}')
            ns.update({'INPUT': inp.as_posix(), 'OUT': out.as_posix()})
            fake = ns['train'].run_one = Fake(out, stop_after)
            buf, (real, spy) = io.StringIO(), spy_on_sealed(out)
            builtins.open = spy
            try:
                with contextlib.redirect_stdout(buf):
                    exec(cells[3].replace("RUNS = ['A']", f'RUNS = {runs!r}'), ns)
                    try:
                        exec(cells[4], ns)
                    except Stop:
                        pass
                    exec(cells[5], ns)
            finally:
                builtins.open = real
            text = buf.getvalue()
            saved = pd.read_csv(out / 'tune_runs.csv')
            print(f'session {k}: RUNS={runs} -> trained {len(fake.calls)}, saved runs in total {len(saved)}')
            return fake, saved, text, out

        # wrong data: the clean file under the v2 name is refused before anything is trained
        bad = tmp / 'bad'
        (bad / 'v2').mkdir(parents=True)
        shutil.copytree(code, bad / 'seniordev-code')
        shutil.copy(ROOT / 'final_dataset_clean.jsonl', bad / 'v2' / 'final_dataset_v2.jsonl')
        ns = {}
        exec(setup_cell(bad, tmp / 'outbad'), ns)
        try:
            exec(cells[2], ns)
        except ValueError as e:
            assert 'WRONG dataset version' in str(e); print('ok: other data under the v2 name is refused before training')
        else:
            raise AssertionError('the clean data was accepted as v2')
        for m in [m for m in sys.modules if m.split('.')[0] == 'seniordev_sec']:
            del sys.modules[m]
        sys.path[:] = [x for x in sys.path if not Path(x).is_relative_to(bad)]

        # the real data, loaded and checked once; the sessions then only differ in Input / output / RUNS
        first = tmp / 'in0'                               # kept: lazy imports read the code from here later
        (first / 'v2').mkdir(parents=True)
        shutil.copytree(code, first / 'seniordev-code')
        shutil.copy(ROOT / 'final_dataset_v2.jsonl', first / 'v2')
        ns = {}
        exec(setup_cell(first, tmp / 'out1'), ns)
        assert Path(ns['seniordev_sec'].__file__).is_relative_to(first)
        with contextlib.redirect_stdout(io.StringIO()) as b:
            exec(cells[2], ns)
        assert 'data v2 ok' in b.getvalue()
        tune = ns['tune']
        base_secure_w = sum(c[3] for c in ns['chunks'][0] if c[2] == 0)

        # session 1: 3 runs of A asked by name, B asked too (it must wait), stopped after 2 runs
        f, saved, text, out = session(1, ['lr1e-05_ep4_s1', 'lr1e-05_ep6_s1', 'lr2e-05_ep4_s1', 'B'], stop_after=2)
        assert len(f.calls) == 2 and list(saved.run_id) == ['lr1e-05_ep4_s1', 'lr1e-05_ep6_s1'], 'not saved after every run'
        assert len(list(out.glob('*.npz'))) == 2 and 'waiting for all of A' in text
        assert all(not c[2] and c[7] == (c[1],) for c in f.calls)
        assert sorted(p.name for p in (out / 'sealed').glob('*')) == ['lr1e-05_ep4_s1_test.npz', 'lr1e-05_ep6_s1_test.npz']

        # session 2: all of A and B; the 2 saved runs are not done again
        f, saved, text, out = session(2, ['A', 'B'])
        assert len(f.calls) == 6 and len(saved) == 8 and len(list(out.glob('*.npz'))) == 8
        assert {(c[3], c[4]) for c in f.calls[:4]} == {(2e-5, 4), (2e-5, 6), (3e-5, 4), (3e-5, 6)}, 'saved runs were done again'
        best_a = saved[saved.phase == 'A'].sort_values('val_pr_auc').config.iloc[-1]
        assert best_a == 'lr2e-05_ep4', best_a
        b = {c[5:7]: c for c in f.calls[-2:]}
        assert set(b) == {('oversample', False), ('weights', True)} and all((c[3], c[4]) == (2e-5, 4) for c in b.values())
        assert b['weights', True][8] != base_secure_w and b['oversample', False][8] == base_secure_w, 'source balancing not applied'
        assert 'no decision yet' in text and 'TEST' not in text and not (out / 'decision.json').exists()
        assert len(list((out / 'sealed').glob('*_test.npz'))) == 6

        # session 3: C, stopped after 3 runs
        f, saved, text, out = session(3, ['C'], stop_after=3)
        C = tune.plan(saved)['C'][0]
        assert C == [f'{c}_s{k}' for c in ('lr2e-05_ep4_oversample', 'lr2e-05_ep4', tune.CURRENT) for k in (2, 3)], C
        assert len(f.calls) == 3 and len(saved) == 11 and not (out / 'decision.json').exists() and 'TEST' not in text
        try:
            tune.run('test_lr2e-05_ep4_oversample_s1', saved, ns['df'], ns['splits'], ns['chunks'], ns['ctx'], ns['tok'], ns['R'], ns['OUT'])
        except AssertionError as e:
            assert 'after the decision' in str(e); print('ok: a test run before the decision is refused')
        else:
            raise AssertionError('a test run before the decision was accepted')
        try:
            tune.read_sealed(str(out / 'sealed' / 'lr2e-05_ep4_oversample_s2_test.npz'), ns['OUT'])
        except AssertionError as e:
            assert 'decision.json' in str(e); print('ok: reading a sealed file before the decision is refused')
        else:
            raise AssertionError('a sealed file was read before the decision')
        assert SEALED_READS == [], f'sealed files were read before the decision: {SEALED_READS}'
        print('ok: sessions 1-3 wrote', sum(len(list((tmp / f'out{k}' / 'sealed').glob('*'))) for k in (1, 2, 3)),
              'sealed files and read none of them')
        (out / 'sealed' / 'lr2e-05_ep4_oversample_s2_test.npz').unlink()        # lost: phase D must train seed 2 only

        # session 4: the rest of C, the decision, then D: seeds 1 and 3 from their sealed files, seed 2 trained again
        f, saved, text, out = session(4, ['C', 'D'])
        assert [c[2] for c in f.calls] == [False] * 3 + [True] and f.calls[3][1] == 2 and len(saved) == 17
        assert sorted(SEALED_READS) == [('lr2e-05_ep4_oversample_s1_test.npz', True), ('lr2e-05_ep4_oversample_s3_test.npz', True)], SEALED_READS
        assert 'sealed test predictions NOT found' in text
        D = saved[saved.phase == 'D'].set_index('seed')
        assert D.from_sealed.tolist() == [True, False, True]
        with np.load(tmp / 'in4' / 'session2' / 'sealed' / 'lr2e-05_ep4_oversample_s1_test.npz') as a, \
                np.load(out / 'baseline_v2' / 'control_seed1.npz') as b:
            assert np.array_equal(a['P_test'], b['P_test'])
        d = json.loads((out / 'decision.json').read_text())
        assert d['winner'] == 'lr2e-05_ep4_oversample' and d['challenger_wins'] and set(d['val_pr_auc']) == {
            'lr2e-05_ep4_oversample', 'lr2e-05_ep4', tune.CURRENT}
        assert (f.calls[3][3:7]) == (2e-5, 4, 'oversample', False)
        assert text.index('decision:') < text.index('TEST, baseline v2')
        assert all('test_' not in c for c in saved[saved.phase != 'D'].columns if saved[saved.phase != 'D'][c].notna().any())
        for k in (1, 2, 3):
            with np.load(out / 'baseline_v2' / f'control_seed{k}.npz') as z:
                assert 'P_test' in z.files
        R = pd.read_csv(out / 'baseline_v2' / 'runs.csv')
        assert list(R.seed) == [1, 2, 3] and (R.arm == 'control').all() and 'pr_auc' in R and 'pair_acc' in R
        assert json.loads((out / 'baseline_v2' / 'recipe.json').read_text())['config'] == d['winner']
        assert (out / 'baseline_v2' / 'headline.csv').exists() and len(list(out.glob('*.npz'))) == 14
        print('\n' + text[text.index('decision:'):])
    print('ok: 17 runs over 4 sessions (14 trained in A-C + 1 seed of D trained again, 2 seeds of D from sealed files), each saved\n'
          '    at once, none done twice; sealed files read only after decision.json, and only those of the winner')


if __name__ == '__main__':
    main()
