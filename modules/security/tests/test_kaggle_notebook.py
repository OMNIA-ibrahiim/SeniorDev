"""Run the generated Kaggle notebook here, in a made-up /kaggle/input, WITHOUT training: run_all is replaced by the 6 saved
stage-1 npz, so the notebook must print the stage-1 tables again. Also checks that another code version only gives a warning.

python tests/test_kaggle_notebook.py          (about a minute)
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

import torch  # noqa: F401  first: on Windows torch fails to load after pandas (WinError 1114)
import nbformat
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import make_notebook                                      # noqa: E402

FINAL = ROOT / 'stage1_semgrep' / 'results' / 'final'
for m in [m for m in sys.modules if m.split('.')[0] == 'seniordev_sec']:
    del sys.modules[m]                                    # the notebook must import the code of the zip, not src/
sys.path.remove(str(ROOT / 'src'))


def saved_runs(ns):
    def run_all(contexts, splits, chunks, tok, recipe, out_dir):
        from seniordev_sec.eval.metrics import evaluate_run
        runs, probs = [], {}
        for seed in recipe.seeds:
            for arm in contexts:
                z = np.load(FINAL / f'{arm}_seed{seed}.npz')
                probs[arm, seed] = z['P_test']
                runs.append({'arm': arm, 'seed': seed, **evaluate_run(z['P_val'], z['P_test'], splits[1], splits[2])})
        return runs, probs
    ns['train'].run_all = run_all


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        inp, out = tmp / 'input', tmp / 'out'
        path, digest = make_notebook.make('semgrep', tmp, tmp / 'code.zip')
        nbformat.validate(nbformat.read(path, as_version=4))
        with zipfile.ZipFile(tmp / 'code.zip') as z:
            z.extractall(inp / 'seniordev-code')
        (inp / 'clean').mkdir(); out.mkdir()
        shutil.copy(ROOT / 'final_dataset_clean.jsonl', inp / 'clean')
        cells = [''.join(c['source']) for c in json.loads(path.read_text(encoding='utf-8'))['cells']]
        setup = cells[1]
        for a, b in [('!pip -q install transformers\n', ''), ("'/kaggle/input', '/kaggle/working/semgrep'", f'{inp.as_posix()!r}, {out.as_posix()!r}')]:
            assert setup.count(a) == 1, a
            setup = setup.replace(a, b)

        f = inp / 'seniordev-code' / 'seniordev_sec' / 'config.py'
        good = f.read_bytes()
        f.write_bytes(good.replace(b'lr: float = 1e-5', b'lr: float = 2e-5'))
        assert f.read_bytes() != good
        out_buf, ns = io.StringIO(), {}
        with contextlib.redirect_stdout(out_buf):
            exec(setup, ns)                              # must not stop
        assert 'WARNING: seniordev-code is another version' in out_buf.getvalue(), out_buf.getvalue()
        assert ns['CODE_HASH'] == ns['got'] != digest, 'the recorded hash must be the one of the code that runs'
        assert ns['R'].lr == 2e-5, 'the notebook did not go on with the changed code'
        print('ok: a changed code version only prints a warning, and the hash of the code that runs is recorded')
        f.write_bytes(good)
        for m in [m for m in sys.modules if m.split('.')[0] == 'seniordev_sec']:
            del sys.modules[m]                            # import the unchanged code again below
        for c in (inp / 'seniordev-code').rglob('__pycache__'):
            shutil.rmtree(c)                              # same file size: a cached .pyc could hide the restored file

        ns = {}
        exec(setup, ns)
        assert Path(ns['seniordev_sec'].__file__).is_relative_to(inp)
        exec(cells[2], ns)
        saved_runs(ns)
        exec(cells[3], ns)
        exec(cells[4], ns)
        a, b = pd.read_csv(out / 'table.csv', dtype=str), pd.read_csv(FINAL / 'table.csv', dtype=str)
        assert a.equals(b.drop(columns='old baseline (old data)')), 'table.csv differs'
        assert (out / 'by_finding.csv').read_text() == (FINAL / 'by_finding.csv').read_text(), 'by_finding.csv differs'
    print('\nok: the notebook runs from the zip and gives the stage-1 tables (training replaced by the saved npz)')


if __name__ == '__main__':
    main()
