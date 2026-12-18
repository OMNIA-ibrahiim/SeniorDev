"""Confusion matrices and example candidates for results/error_analysis.md (v2 test).
Examples are picked by a fixed rule (shortest first), never by score, so they are not cherry-picked."""
import argparse
import io
import sys
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from seniordev_sec.config import DATASETS, LABELS          # noqa: E402
from seniordev_sec.data.load import load_clean             # noqa: E402


def confusion(y, P):
    M = np.zeros((5, 5))
    np.add.at(M, (y, P.argmax(1)), 1)
    return M


def to_csv(M, path):
    pd.DataFrame(np.round(M, 2), index=[f'true_{l}' for l in LABELS], columns=[f'pred_{l}' for l in LABELS]) \
        .rename_axis('true\\pred').to_csv(path)


def pick(df, mask, key, n=3, max_lines=14):
    d = df[mask & (df.nlines <= max_lines)].sort_values(['nlines', 'sample_id'])
    out, seen = [], set()
    for _, r in d.iterrows():               # one class each first
        if r[key] not in seen:
            out.append(r); seen.add(r[key])
        if len(out) == n:
            return out
    for _, r in d.iterrows():               # then fill with the next shortest
        if all(r.sample_id != o.sample_id for o in out):
            out.append(r)
        if len(out) == n:
            break
    return out


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--zip', default=str(ROOT.parent / 'results.zip'))
    ap.add_argument('--final', default=str(ROOT / 'final_model' / 'semgrep_seed1.npz'))
    a = ap.parse_args()
    DS = DATASETS['v2']
    df = load_clean(ROOT / DS['file'], DS['counts'])
    te = df[df.split == 'test'].reset_index(drop=True)
    y = te.yi.values
    Ms = []
    with zipfile.ZipFile(a.zip) as z:
        for k in (1, 2, 3):
            with np.load(io.BytesIO(z.read(f'tune_v2/baseline_v2/control_seed{k}.npz')), allow_pickle=False) as n:
                assert list(n['sid_test']) == te.sample_id.astype(str).tolist(), f'baseline seed {k}: other test methods or order'
                Ms.append(confusion(y, n['P_test']))
                if k == 1:
                    Pb = np.zeros_like(n['P_test'])
                Pb += n['P_test'] / 3
    with np.load(a.final, allow_pickle=False) as n:
        assert list(n['sid_test']) == te.sample_id.astype(str).tolist(), 'final model: other test methods or order'
        Pf = n['P_test']
    Mb, Mf = np.mean(Ms, 0), confusion(y, Pf)
    to_csv(Mb, ROOT / 'results' / 'confusion_matrix.csv')
    to_csv(Mf, ROOT / 'results' / 'confusion_matrix_semgrep_v2_seed1.csv')
    for name, M in (('baseline v2, mean of 3 seeds', Mb), ('semgrep v2 seed 1 (final model)', Mf)):
        print(f'\n{name}\n', pd.DataFrame(np.round(M, 2), index=LABELS, columns=LABELS).to_string())

    rev = pd.read_csv(ROOT / 'label_review' / 'claude_review.csv', dtype={'sample_id': str}, encoding='utf-8-sig')
    real = set(rev.sample_id[rev.verdict == 'real_fix'])
    te['nlines'] = te.source_code.str.count('\n') + 1
    te['pred'] = [LABELS[i] for i in Pf.argmax(1)]
    te['p_secure'] = Pf[:, 0]
    te['pred_base'] = [LABELS[i] for i in Pb.argmax(1)]
    vul = (te.y != 'SECURE') & te.sample_id.isin(real)
    groups = {'caught': (pick(te, vul & (te.pred == te.y), 'y')),
              'missed': (pick(te, vul & (te.pred == 'SECURE'), 'y')),
              'false alarm': (pick(te, (te.y == 'SECURE') & (te.pred != 'SECURE'), 'pred'))}
    for g, rows in groups.items():
        print(f'\n===== {g} =====')
        for r in rows:
            print(f"\n{r.sample_id} | {r.group} | {r.method_name} | true {r.y} | model {r.pred} (P(SECURE) {r.p_secure:.2f}) | "
                  f"baseline v2 {r.pred_base}\n{r.source_code}")
