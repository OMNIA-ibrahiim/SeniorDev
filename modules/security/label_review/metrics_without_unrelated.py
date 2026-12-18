"""Model metrics on the v2 test (a) as it is and (b) without the vulnerable methods the AI-only label review called
'unrelated' (label_review/claude_review.csv). Read-only: the dataset and its labels are not changed; (b) only drops rows
of the test table before scoring. Nothing is chosen here (rule 1): the review was done without looking at predictions,
and argmax stays the decision.

    python label_review/metrics_without_unrelated.py --baseline <folder with baseline_v2/> [--semgrep <folder with semgrep_v2 npz>]
"""
import argparse
import glob
import os
import sys

import torch  # noqa: F401  (first: on Windows torch fails to load its DLLs after pandas)
import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
from transformers import AutoTokenizer  # noqa: E402

from seniordev_sec import config  # noqa: E402
from seniordev_sec.data import load, prepare  # noqa: E402
from seniordev_sec.eval import baseline  # noqa: E402
from seniordev_sec.eval.metrics import evaluate, val_threshold  # noqa: E402
from sklearn.metrics import f1_score  # noqa: E402

SHOW = ['pr_auc', 'roc_auc', 'strat_auc', 'binary_f1', 'binary_precision', 'binary_recall', 'fpr_secure', 'macro_f1',
        'cwe_acc_on_detected', 'pair_acc', 'f1_at_val_thr']


def score(Pv, Pt, va, te, keep):
    """Metrics on the rows `keep` of the test (the val threshold is reported only, as in evaluate_run)."""
    t, P = te[keep], Pt[keep]
    r = evaluate(P, t)
    thr = val_threshold(Pv, va)
    r['f1_at_val_thr'] = f1_score((t.yi.values != 0).astype(int), (1 - P[:, 0] >= thr).astype(int), zero_division=0)
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--baseline', required=True)
    ap.add_argument('--semgrep', default=None)
    a = ap.parse_args()
    R = config.Recipe()
    DS = config.DATASETS['v2']
    tok = AutoTokenizer.from_pretrained(R.model_name)
    df = prepare.add_features(load.load_clean(os.path.join(ROOT, DS['file']), DS['counts']), tok)
    _, va, te = splits = prepare.make_splits(df, R)
    for d in splits:
        d['has_finding'] = False
    rev = pd.read_csv(os.path.join(ROOT, 'label_review', 'claude_review.csv'), dtype=str, encoding='utf-8-sig')
    vul = te[te.y != 'SECURE']
    assert set(rev.sample_id) == set(vul.sample_id.astype(str)) and len(rev) == 180, 'the review must cover the 180 test vulnerable methods'
    unrelated = set(rev.sample_id[rev.verdict == 'unrelated'])
    keep = ~te.sample_id.astype(str).isin(unrelated).values
    print(f'test: {len(te)} methods, {int((te.y != "SECURE").sum())} vulnerable; without unrelated: {int(keep.sum())} methods, '
          f'{int(((te.y != "SECURE") & keep).sum())} vulnerable ({len(unrelated)} dropped)')

    runs, probs, folder = baseline.load([a.baseline], splits, R)      # every check of eval/baseline.py
    arms = {'baseline v2': {k: (folder, f'control_seed{k}.npz') for k in (1, 2, 3)}}
    if a.semgrep:
        hits = {k: sorted(glob.glob(f'{a.semgrep}/**/semgrep_seed{k}.npz', recursive=True)) for k in (1, 2, 3)}
        assert all(len(h) == 1 for h in hits.values()), f'semgrep_v2 npz: {hits}'
        arms['semgrep v2'] = {k: (os.path.dirname(h[0]), os.path.basename(h[0])) for k, h in hits.items()}
    rows = []
    for arm, files in arms.items():
        for k, (d, f) in files.items():
            with np.load(os.path.join(d, f), allow_pickle=False) as z:
                Pv, Pt = z['P_val'], z['P_test']
                assert list(z['sid_val']) == list(va.sample_id.astype(str)) and list(z['sid_test']) == list(te.sample_id.astype(str))
            for name, m in (('(a) full test', np.ones(len(te), bool)), ('(b) without unrelated', keep)):
                rows.append({'arm': arm, 'seed': k, 'test': name, **score(Pv, Pt, va, te, m)})
    T = pd.DataFrame(rows)
    out = os.path.join(ROOT, 'label_review', 'metrics_without_unrelated.csv')
    T.to_csv(out, index=False)
    g = T.groupby(['arm', 'test'])[SHOW]
    S = g.mean().round(3).astype(str) + ' ± ' + g.std().round(3).astype(str)
    print(S.T.to_string())
    print('per-seed rows:', out)


if __name__ == '__main__':
    main()
