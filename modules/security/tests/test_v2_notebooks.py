"""Run the three v2 notebooks (kaggle/seniordev_random_v2.ipynb, seniordev_semgrep_v2.ipynb, seniordev_final_model.ipynb) here, WITHOUT training:
train.run_one is replaced by a fake that makes up probabilities. Uses the real final_dataset_v2.jsonl and a made-up
baseline_v2/ folder shaped like the output of the tuning, phase D.

Checks: the pinned versions stop the notebook; the random split counts, the 114 pairs and the chunks are asserted (a changed
split_random is refused); the findings are moved (1029 moved, 0 lost, 1 method not in v2); only the semgrep arm is trained;
a wrong baseline (other config, other order, other saved metrics) is refused; every run is saved at once; the final tables
have the shape of stage 1 (without the old-baseline column).
final_model: T4 x2 and the data sha256 are checked; ONE run (semgrep, seed 1, Semgrep context) saves a model that loads with
from_pretrained; model_card.json has the exact input; the comparison with semgrep_v2 seed 1 is skipped / equal / flagged.

python tests/test_v2_notebooks.py          (about 4 minutes, CPU)
"""
import contextlib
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

PIN_START = "BASE = config.DATASETS['v2']['baseline']"


class Stop(Exception):
    """A session that ends in the middle."""


def probs(d, name, seed, part):
    rng = np.random.default_rng(zlib.crc32(f'{name}|{seed}|{part}'.encode()))
    z = rng.normal(size=(len(d), 5)) + (0.9 + 0.05 * seed) * np.eye(5)[d.yi.values]
    return np.exp(z) / np.exp(z).sum(1, keepdims=True)


class Fake:
    def __init__(self, stop_after=None):
        self.stop_after, self.calls = stop_after, []

    def __call__(self, arm, seed, splits, chunks, ctx, tok, recipe, out_dir, with_test=True, seal_test=None, save_model=None):
        from seniordev_sec.eval.metrics import evaluate_run
        if self.stop_after is not None and len(self.calls) == self.stop_after:
            raise Stop()
        assert with_test and seal_test is None
        _, va, te = splits
        self.calls.append((arm, seed, len(splits[0]), len(chunks[0]), ctx))
        Pv, Pt = probs(va, arm, seed, 'val'), probs(te, arm, seed, 'test')
        np.savez(f'{out_dir}/{arm}_seed{seed}.npz', P_val=Pv, sid_val=va.sample_id.values.astype(str), P_test=Pt,
                 sid_test=te.sample_id.values.astype(str))
        if save_model is not None:                     # a tiny random model, saved as run_one saves the real one
            from transformers import RobertaConfig, RobertaForSequenceClassification
            from seniordev_sec.config import LABELS
            m = RobertaForSequenceClassification(RobertaConfig(vocab_size=50265, hidden_size=16, num_hidden_layers=1, num_attention_heads=2,
                                                               intermediate_size=32, max_position_embeddings=514, num_labels=5))
            m.config.id2label, m.config.label2id = dict(enumerate(LABELS)), {l: i for i, l in enumerate(LABELS)}
            m.save_pretrained(save_model)
            self.saved = save_model
        log = [{'arm': arm, 'seed': seed, 'epoch': e + 1, 'train_loss': 1.0 / (e + 1), 'val_pr_auc': 0.1 * e} for e in range(recipe.epochs)]
        return {'arm': arm, 'seed': seed, **evaluate_run(Pv, Pt, va, te)}, log, Pt


def make_baseline(folder, splits, config='lr1e-05_ep6'):
    """A baseline_v2/ folder shaped like the output of phase D (has_finding all False there)."""
    from seniordev_sec.eval.metrics import evaluate_run
    b = Path(folder) / 'tune_v2' / 'baseline_v2'
    b.mkdir(parents=True)
    va, te = splits[1].copy(), splits[2].copy()
    va['has_finding'] = te['has_finding'] = False
    rows = []
    for k in (1, 2, 3):
        Pv, Pt = probs(va, 'control', k, 'val'), probs(te, 'control', k, 'test')
        np.savez(b / f'control_seed{k}.npz', P_val=Pv, sid_val=va.sample_id.values.astype(str), P_test=Pt,
                 sid_test=te.sample_id.values.astype(str))
        rows.append({'arm': 'control', 'seed': k, **evaluate_run(Pv, Pt, va, te)})
    pd.DataFrame(rows).to_csv(b / 'runs.csv', index=False)
    (b / 'recipe.json').write_text(json.dumps({'config': config, 'recipe': {'lr': 1e-05, 'epochs': 6}}))
    return b


def refused(call, words):
    try:
        call()
    except (AssertionError, ValueError) as e:
        assert words in str(e), f'refused, but for another reason: {e}'
        return True
    raise AssertionError(f'not refused (expected: {words})')


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        code = tmp / 'code'
        cells = {}
        for stage in ('random_v2', 'semgrep_v2', 'final_model'):
            path, _ = make_notebook.make(stage, tmp, tmp / 'code.zip')
            nbformat.validate(nbformat.read(path, as_version=4))
            cells[stage] = [''.join(c['source']) for c in json.loads(path.read_text(encoding='utf-8'))['cells']]
        with zipfile.ZipFile(tmp / 'code.zip') as z:
            z.extractall(code)
        inp = tmp / 'input'
        (inp / 'v2').mkdir(parents=True)
        shutil.copytree(code, inp / 'seniordev-code')
        shutil.copy(ROOT / 'final_dataset_v2.jsonl', inp / 'v2')

        def setup(stage, out, pin=True):
            s = cells[stage][1]
            pv = '!pip -q install transformers==5.20.2\n'
            assert s.count(pv) == 1 and s.count(PIN_START) == 1, 'versions not pinned'
            s = s.replace(pv, '').replace("'/kaggle/input', '/kaggle/working/" + stage + "'", f'{inp.as_posix()!r}, {out.as_posix()!r}')
            if not pin:
                s = s[:s.index(PIN_START)]
            return s

        def quiet(text, ns):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exec(text, ns)
            return buf.getvalue()

        def no_gpu(text):
            return text.replace('torch.cuda.get_device_name(0)', "'cpu (test)'")

        # ---------- pinned versions: torch here is a CPU build, so the notebook must stop ----------
        assert refused(lambda: quiet(setup('random_v2', tmp / 'o'), {}), 'baseline v2 used')
        print('ok: other torch / transformers versions stop the notebook (pinned: torch 2.11.0+cu130, transformers 5.20.2, GPU T4)')

        # ---------- random split ----------
        out = tmp / 'out_random'
        ns = {}
        quiet(setup('random_v2', out, pin=False), ns)
        assert Path(ns['seniordev_sec'].__file__).is_relative_to(inp)
        text = quiet(cells['random_v2'][2], ns)
        assert 'pairs (vulnerable + fixed) with methods in both train and test: 114 (project split: 0)' in text
        for row in ('train          8710     328     557      43     370  10008        1298',
                    'test           1082      42      68       6      47   1245         163'):
            assert ' '.join(row.split()) in [' '.join(x.split()) for x in text.splitlines()], row
        print(text[text.index('split_random: methods'):text.index('chunks:')].rstrip())
        tr = ns['splits'][0]
        assert len(tr) == 9955 and set(tr.split_random) == {'train'} and not ns['splits'][2].sample_id.isin(tr.sample_id).any()
        bad = tmp / 'bad'
        shutil.copytree(inp, bad)
        d = pd.read_json(bad / 'v2' / 'final_dataset_v2.jsonl', lines=True, dtype={'sample_id': str})
        i = d.index[(d.split_random == 'train') & (d.cls == 'SECURE')][0]
        d.loc[i, 'split_random'] = 'test'
        d.to_json(bad / 'v2' / 'final_dataset_v2.jsonl', orient='records', lines=True, force_ascii=False)
        nsb = dict(ns, INPUT=bad.as_posix())
        assert refused(lambda: quiet(cells['random_v2'][2], nsb), 'split_random differs from config')
        print('ok: a changed split_random is refused before training')

        base_in = tmp / 'phaseD'
        make_baseline(base_in, ns['prepare'].make_splits(ns['df'], ns['R']))      # the project split, as phase D
        shutil.copytree(base_in, inp / 'phaseD')
        ns['train'].run_one = fake = Fake(stop_after=1)
        try:
            quiet(cells['random_v2'][3], ns)
        except Stop:
            pass
        assert len(pd.read_csv(out / 'runs.csv')) == 1 and (out / 'control_seed1.npz').exists(), 'not saved after the first run'
        shutil.rmtree(out)
        ns['train'].run_one = fake = Fake()
        quiet(cells['random_v2'][3], ns)
        assert [(c[0], c[1], c[2], c[3]) for c in fake.calls] == [('control', k, 9955, 12276) for k in (1, 2, 3)]
        text = quiet(no_gpu(cells['random_v2'][4]), ns)
        T = pd.read_csv(out / 'random_vs_project.csv')
        assert list(T.columns) == ['metric', 'project split (baseline v2)', 'random split', 'difference'] and len(T) == 7
        assert len(pd.read_csv(out / 'runs.csv')) == 3 and (out / 'run_info.json').exists()
        print('ok: random split notebook, 3 runs of control on split_random, each saved at once; table:\n' + T.to_string(index=False))

        # ---------- Semgrep on v2 ----------
        out = tmp / 'out_semgrep'
        ns = {}
        quiet(setup('semgrep_v2', out, pin=False), ns)
        data = cells['semgrep_v2'][2]
        cut = data.index('# the control = baseline v2')
        text = quiet(data[:cut], ns)
        for line in ('moved 1029 | lost 0 {}', 'not in v2 (broken methods removed): 1 methods, 2 findings',
                     'the line only lost a trailing comment: 4 | methods with a finding: 658'):
            assert line in text, line
        print(text[text.index('Semgrep findings'):text.index('split ')].rstrip())
        flagged = [s for s in ns['found']]
        assert ns['contexts']['semgrep'][flagged[0]] != ns['context'].control_context(ns['tok'], [flagged[0]])[flagged[0]]

        B = ns['baseline']
        for name, change, words in (('other config', lambda b: (b / 'recipe.json').write_text(json.dumps({'config': 'lr1e-05_ep4'})), 'the baseline is'),
                                    ('other order', lambda b: np.savez(b / 'control_seed2.npz', **{k: (v[::-1] if k.startswith('sid') else v)
                                                                       for k, v in np.load(b / 'control_seed2.npz').items()}), 'other methods'),
                                    ('other saved metrics', lambda b: pd.read_csv(b / 'runs.csv').assign(pr_auc=0.5).to_csv(b / 'runs.csv', index=False),
                                     'saved metrics differ')):
            w = tmp / f'wrong_{name.replace(" ", "_")}'
            change(make_baseline(w, ns['splits']))
            assert refused(lambda: B.load([w.as_posix()], ns['splits'], ns['R']), words)
            print(f'ok: a baseline with {name} is refused')
        assert refused(lambda: B.load([inp.as_posix(), (tmp / 'wrong_other_config').as_posix()], ns['splits'], ns['R']), 'attach the output')

        text = quiet(data[cut:], ns)
        assert len(ns['base_runs']) == 3 and all(r['arm'] == 'control' for r in ns['base_runs'])
        ns['train'].run_one = fake = Fake(stop_after=2)
        try:
            quiet(cells['semgrep_v2'][3], ns)
        except Stop:
            pass
        assert len(pd.read_csv(out / 'runs.csv')) == 2, 'not saved after every run'
        shutil.rmtree(out)
        ns['train'].run_one = fake = Fake()
        quiet(cells['semgrep_v2'][3], ns)
        assert [(c[0], c[1]) for c in fake.calls] == [('semgrep', k) for k in (1, 2, 3)], 'the control must not be trained'
        assert all(c[4] is ns['contexts']['semgrep'] for c in fake.calls)
        text = quiet(no_gpu(cells['semgrep_v2'][4]), ns)
        T = pd.read_csv(out / 'table.csv')
        stage1 = pd.read_csv(ROOT / 'stage1_semgrep' / 'results' / 'final' / 'table.csv')
        assert list(T.columns) == [c for c in stage1.columns if c != 'old baseline (old data)'], list(T.columns)
        assert list(T.metric) == list(stage1.metric)
        G, G1 = pd.read_csv(out / 'by_finding.csv'), pd.read_csv(ROOT / 'stage1_semgrep' / 'results' / 'final' / 'by_finding.csv')
        assert list(G.columns) == list(G1.columns) and len(G) == len(G1)
        R = pd.read_csv(out / 'runs_with_baseline.csv')
        assert sorted(zip(R.arm, R.seed)) == [('control', k) for k in (1, 2, 3)] + [('semgrep', k) for k in (1, 2, 3)]
        print('ok: semgrep v2 notebook, only the semgrep arm trained (3 seeds, each saved at once); table as in stage 1:')
        print(T.head(4).to_string(index=False))

        # ---------- the final model ----------
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        assert refused(lambda: quiet(setup('final_model', tmp / 'o_final'), {}), 'baseline v2 used')
        out = tmp / 'out_final'
        ns = {}
        quiet(setup('final_model', out, pin=False), ns)
        cfg = ns['config']

        def gpu(text, n=2):
            return no_gpu(text).replace('torch.cuda.device_count()', str(n))
        data = cells['final_model'][2]
        assert refused(lambda: quiet(gpu(data, 1), dict(ns)), 'Accelerator GPU T4 x2')
        assert refused(lambda: quiet(gpu(data), dict(ns, INPUT=bad.as_posix())), 'is another file')
        print('ok: one GPU instead of T4 x2, or another data file (same counts and chunks), is refused before training')
        text = quiet(gpu(data), ns)
        for line in ('moved 1029 | lost 0 {}', 'methods with a finding: 658', 'data file sha256 ok: f36ae5a5ac75dac5'):
            assert line in text, line
        assert 'base_runs' not in ns, 'the final model needs no baseline'
        ns['train'].run_one = fake = Fake()
        quiet(cells['final_model'][3], ns)
        assert [(c[0], c[1]) for c in fake.calls] == [('semgrep', 1)] and fake.calls[0][4] is ns['contexts']['semgrep'], fake.calls
        assert fake.saved == f'{out.as_posix()}/model'
        m = AutoModelForSequenceClassification.from_pretrained(out / 'model')
        t = AutoTokenizer.from_pretrained(out / 'model')
        assert m.config.id2label == dict(enumerate(cfg.LABELS)) and t('int x;')['input_ids'] == ns['tok']('int x;')['input_ids']
        M = pd.read_csv(out / 'metrics.csv')
        assert len(M) == 1 and {'pr_auc', 'binary_f1', 'val_pr_auc', 'val_binary_f1'} <= set(M.columns)
        with np.load(out / 'semgrep_seed1.npz') as z:
            assert list(z['sid_test']) == list(ns['splits'][2].sample_id) and z['P_test'].shape == (1282, 5)
        print('ok: one run (semgrep, seed 1, Semgrep context); model/ loads with from_pretrained (labels named), tokenizer saved')

        text = quiet(cells['final_model'][4], ns)
        assert 'comparison skipped' in text and ns['COMPARE'] is None
        quiet(cells['final_model'][5], ns)
        card = json.loads((out / 'model_card.json').read_text())
        R = ns['R']
        assert card['seed'] == 1 and card['arm'] == 'semgrep' and card['labels'] == {str(i): l for i, l in enumerate(cfg.LABELS)}
        assert card['code_hash'] == ns['CODE_HASH'] and card['data_sha256'] == cfg.DATASETS['v2']['sha256']
        assert card['input']['stride'] == 318 and card['input']['max_len'] == 512 and card['input']['context_tokens'] == 64
        assert card['input']['code_window'] == 444 and card['input']['overlap'] == 126 and card['recipe']['lr'] == 1e-05
        assert card['context']['no_finding'] == 'semgrep: no finding' and card['context']['max_findings'] == 2
        assert card['semgrep']['version'] == '1.187.0' and card['gpu'] == {'name': 'cpu (test)', 'count': 2}
        for k in ('custom', 'community'):
            r = card['semgrep'][k]
            assert list(ns['context'].rules_sha256(ROOT / r['path'])) == [r.get('files', 1), r['sha256']], f'the {k} rules changed'
        assert card['compare_semgrep_v2'] is None
        print('ok: model_card.json (stride 318, context format, labels, data sha256, code hash, frozen Semgrep rules = files here)')

        sv2 = inp / 'sv2' / 'semgrep_v2'                # the semgrep_v2 output made above: its fake seed 1 = the same probabilities
        shutil.copytree(tmp / 'out_semgrep', sv2)
        text = quiet(cells['final_model'][4], ns)
        C = pd.read_csv(out / 'compare_semgrep_v2.csv')
        assert (C.difference == 0).all() and ns['COMPARE']['argmax_changed'] == 0 and 'F1 within 0.01' in text, text
        assert all(ns['COMPARE']['same_setup'].values()), ns['COMPARE']['same_setup']
        with np.load(sv2 / 'semgrep_seed1.npz') as z:
            arrays = {k: z[k] for k in z.files}
        P = arrays['P_test'].copy()
        flip = np.where(ns['splits'][2].yi.values != 0)[0][:30]
        P[flip] = np.eye(5)[0]                           # 30 vulnerable methods now called secure
        np.savez(sv2 / 'semgrep_seed1.npz', **{**arrays, 'P_test': P})
        R2 = pd.read_csv(sv2 / 'runs.csv')
        R2.loc[(R2.arm == 'semgrep') & (R2.seed == 1), 'binary_f1'] -= 0.05
        R2.to_csv(sv2 / 'runs.csv', index=False)
        text = quiet(cells['final_model'][4], ns)
        assert 'F1 differs by more than 0.01 (+0.050)' in text and 'GPU non-determinism' in text, text
        print('ok: the comparison with semgrep_v2 seed 1: skipped if not attached, equal when the same, flagged when F1 differs:')
        print('   ' + text.strip().splitlines()[-1])
        quiet(cells['final_model'][5], ns)
        assert json.loads((out / 'model_card.json').read_text())['compare_semgrep_v2']['secure_vs_vulnerable_changed'] > 0
    print('\nok: the three v2 notebooks run from the zip (training replaced by a fake)')


if __name__ == '__main__':
    main()
