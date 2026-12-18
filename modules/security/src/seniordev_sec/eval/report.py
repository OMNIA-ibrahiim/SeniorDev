"""Tables over the 3 seeds. `runs` has one row per (arm, seed): the rows of runs.csv."""
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

from ..config import LOWER_IS_BETTER, MAIN_METRICS, NOISE_FLOOR

HEADLINE = ['binary_f1', 'binary_precision', 'binary_recall', 'fpr_secure', 'f1_CWE-89', 'f1_CWE-79', 'f1_CWE-78', 'f1_CWE-22',
            'macro_f1']
METRICS = ['pr_auc', 'binary_f1', 'f1_at_val_thr', 'pair_acc', 'binary_precision', 'binary_recall', 'fpr_secure', 'macro_f1',
           'f1_CWE-89', 'f1_CWE-79', 'f1_CWE-78', 'f1_CWE-22', 'auc_vs_patched', 'roc_auc', 'strat_auc', 'pr_auc_no_finding',
           'f1_no_finding']


def _ms(x):
    return f'{x.mean():.3f} +/- {x.std():.3f}'


def headline(runs):
    """Mean +/- std over the seeds, one column per arm."""
    runs_df = pd.DataFrame(runs)
    return pd.DataFrame([{'metric': metric, **{arm: _ms(group[metric]) for arm, group in runs_df.groupby('arm', sort=False)}}
                         for metric in HEADLINE])


def compare(runs, base='control', new='semgrep', reference=None, reference_name='reference'):
    """Paired comparison on the same seeds. A gain counts only if it beats the noise floor AND is positive on every
    seed, and only on MAIN_METRICS (decided before training)."""
    runs_df = pd.DataFrame(runs)
    base_runs, new_runs = runs_df[runs_df.arm == base].set_index('seed'), runs_df[runs_df.arm == new].set_index('seed')
    if not len(base_runs) or set(base_runs.index) != set(new_runs.index):
        raise ValueError(f'both arms need the same seeds: {base} {sorted(base_runs.index)}, {new} {sorted(new_runs.index)}')
    rows = []
    for metric in METRICS:
        diff = new_runs[metric] - base_runs[metric]
        noise = max(2 * base_runs[metric].std(), NOISE_FLOOR.get(metric, 0.0))
        sign = -1 if metric in LOWER_IS_BETTER else 1
        rows.append({'metric': metric, **({reference_name: reference.get(metric, '-')} if reference is not None else {}),
                     base: _ms(base_runs[metric]), new: _ms(new_runs[metric]),
                     'diff': f'{diff.mean():+.3f}',
                     'per seed': ' '.join(f'{seed_diff:+.3f}' for seed_diff in diff),
                     'noise floor': f'{noise:.3f}',
                     'real gain?': (('YES' if (sign * diff > 0).all() and sign * diff.mean() > noise else 'no')
                                    if metric in MAIN_METRICS else '')})
    return pd.DataFrame(rows)


UNPAIRED = ['roc_auc', 'pr_auc', 'binary_f1', 'binary_precision', 'binary_recall', 'pair_acc', 'strat_auc']


def unpaired(runs_a, runs_b, name_a, name_b, metrics=UNPAIRED):
    """Runs on different test sets (project vs random split): not paired, so no "real gain" verdict."""
    df_a, df_b = pd.DataFrame(runs_a), pd.DataFrame(runs_b)
    return pd.DataFrame([{'metric': metric, name_a: _ms(df_a[metric]), name_b: _ms(df_b[metric]),
                          'difference': f'{df_b[metric].mean() - df_a[metric].mean():+.3f}'}
                         for metric in metrics])


def same_seed(a, Pa, b, Pb, te, names=('final model', 'semgrep_v2')):
    """Two runs that should be identical (same setup and seed): how much do they differ? -> (table, facts)"""
    assert Pa.shape == Pb.shape == (len(te), 5), 'the two runs must score the same test methods'
    table = pd.DataFrame([{'metric': metric, names[0]: round(float(a[metric]), 4), names[1]: round(float(b[metric]), 4),
                       'difference': round(float(a[metric]) - float(b[metric]), 4)}
                      for metric in METRICS if metric in a and metric in b])
    changed = Pa.argmax(1) != Pb.argmax(1)
    flip = (Pa.argmax(1) != 0) != (Pb.argmax(1) != 0)
    facts = {'argmax_changed': int(changed.sum()), 'secure_vs_vulnerable_changed': int(flip.sum()),
             'of_them_vulnerable': int((flip & (te.yi.values != 0)).sum()), 'max_prob_diff': float(np.abs(Pa - Pb).max()),
             'f1_diff': float(a['binary_f1']) - float(b['binary_f1'])}
    return table, facts


def by_finding(probs, te, arms=('control', 'semgrep'), seeds=(1, 2, 3), names=('flagged by Semgrep', 'not flagged')):
    """Test methods with and without a finding. probs: {(arm, seed): P_test}."""
    is_vuln, flagged, rows = te.yi.values != 0, te.has_finding.values, []
    for arm in arms:
        for name, mask in zip(names, (flagged, ~flagged)):
            per_seed = []
            for seed in seeds:
                pred, truth = probs[arm, seed][mask].argmax(1) != 0, is_vuln[mask]
                tp, fp, fn = (pred & truth).sum(), (pred & ~truth).sum(), (~pred & truth).sum()
                per_seed.append([tp / max(tp + fp, 1),                    # precision
                                 tp / max(tp + fn, 1),                    # recall
                                 2 * tp / max(2 * tp + fp + fn, 1),       # F1
                                 fp / max((~truth).sum(), 1),             # FPR
                          average_precision_score(truth, 1 - probs[arm, seed][mask][:, 0])])
            per_seed = np.array(per_seed)
            rows.append({'group': name, 'model': arm, 'methods': int(mask.sum()), 'vulnerable': int(is_vuln[mask].sum()),
                        **{col: f'{per_seed[:, i].mean():.3f} +/- {per_seed[:, i].std(ddof=1):.3f}'
                           for i, col in enumerate(['precision', 'recall', 'F1', 'FPR', 'PR-AUC'])}})
    return pd.DataFrame(rows).sort_values('group', kind='stable')

