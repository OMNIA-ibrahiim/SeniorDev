"""Metrics of one run. The decision is always argmax over the 5 classes.
No accuracy on purpose: always answering "secure" scores 0.86."""
import numpy as np
from sklearn.metrics import (average_precision_score, f1_score, precision_recall_curve, precision_recall_fscore_support,
                             roc_auc_score)

from ..config import LABELS


def strat_auc(y, s, length, nb=10):
    """ROC-AUC inside length bins, so the model can't win just by using method length."""
    edges = np.unique(np.quantile(length, np.linspace(0, 1, nb + 1)))
    bins = np.digitize(length, edges[1:-1])
    num = den = 0.0
    for bin_id in np.unique(bins):
        mask = bins == bin_id
        n_pos, n_neg = (y[mask] == 1).sum(), (y[mask] == 0).sum()
        if n_pos and n_neg:
            num += roc_auc_score(y[mask], s[mask]) * n_pos * n_neg
            den += n_pos * n_neg
    return num / den


def evaluate(P, df):
    y_true = df.yi.values
    y_pred = P.argmax(1)
    is_vuln, pred_vuln = (y_true != 0).astype(int), (y_pred != 0).astype(int)
    score = 1 - P[:, 0]
    precision, recall, f1b, _ = precision_recall_fscore_support(is_vuln, pred_vuln, average='binary', zero_division=0)
    per_class = f1_score(y_true, y_pred, labels=range(len(LABELS)), average=None, zero_division=0)
    detected = (y_true != 0) & (y_pred != 0)
    res = {'strat_auc': strat_auc(is_vuln, score, df.ntok.values), 'roc_auc': roc_auc_score(is_vuln, score),
         'pr_auc': average_precision_score(is_vuln, score),
         'binary_f1': f1b, 'binary_precision': precision, 'binary_recall': recall,
         'fpr_secure': ((pred_vuln == 1) & (is_vuln == 0)).sum() / max(1, (is_vuln == 0).sum()),
         'macro_f1': f1_score(y_true, y_pred, average='macro'),
         'cwe_acc_on_detected': float((y_pred[detected] == y_true[detected]).mean()) if detected.any() else float('nan')}
    res.update({f'f1_{label}': value for label, value in zip(LABELS, per_class)})
    # pair accuracy: a vulnerable method scored above its own fixed version
    score_of = dict(zip(df.sample_id, score))
    paired = df[df.pair_key.notna()]
    pairs = paired[paired.y != 'SECURE'][['pair_key', 'sample_id']].merge(
        paired[paired.secure_kind == 'patched'][['pair_key', 'sample_id']], on='pair_key', suffixes=('_v', '_p'))
    res['pair_acc'] = (float(np.mean([score_of[vuln_id] > score_of[patched_id]
                                      for vuln_id, patched_id in zip(pairs.sample_id_v, pairs.sample_id_p)]))
                       if len(pairs) else float('nan'))
    mask = (is_vuln == 1) | (df.secure_kind.values == 'patched')
    res['auc_vs_patched'] = roc_auc_score(is_vuln[mask], score[mask])
    for src in ['javavulbench', 'megavul', 'cvefixes']:
        mask = df.source.values == src
        res[f'auc_{src}'] = roc_auc_score(is_vuln[mask], score[mask]) if len(set(is_vuln[mask])) > 1 else float('nan')
    return res


def val_threshold(Pv, va):
    """Best-F1 threshold on validation. Only reported: argmax stays the decision rule."""
    precision, recall, thresholds = precision_recall_curve((va.yi.values != 0).astype(int), 1 - Pv[:, 0])
    return float(thresholds[np.argmax((2 * precision * recall / np.maximum(precision + recall, 1e-9))[:-1])])


def evaluate_run(Pv, Pt, va, te):
    """All metrics saved for one run."""
    res = evaluate(Pt, te)
    thr = val_threshold(Pv, va)
    is_vuln = (te.yi.values != 0).astype(int)
    res['val_thr'] = thr
    res['f1_at_val_thr'] = f1_score(is_vuln, (1 - Pt[:, 0] >= thr).astype(int), zero_division=0)
    no_finding = ~te.has_finding.values                  # shortcut check: does it still work without a finding?
    res['pr_auc_no_finding'] = average_precision_score(is_vuln[no_finding], 1 - Pt[no_finding, 0])
    res['f1_no_finding'] = f1_score(is_vuln[no_finding], (Pt[no_finding].argmax(1) != 0).astype(int), zero_division=0)
    return res
