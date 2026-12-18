"""Binary metrics for the JavaVulBench notebook (no accuracy, rule 10)."""
import numpy as np
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score


def binary_metrics(y, pred, score):
    y, pred, score = np.asarray(y), np.asarray(pred), np.asarray(score)
    n_vuln = int((y == 1).sum())
    r = {'n_methods': int(len(y)), 'n_vulnerable': n_vuln}
    if n_vuln == 0 or n_vuln == len(y):
        return {**r, **{k: float('nan') for k in ('f1', 'precision', 'recall', 'fpr', 'pr_auc')}}
    r.update(f1=f1_score(y, pred, zero_division=0), precision=precision_score(y, pred, zero_division=0),
             recall=recall_score(y, pred, zero_division=0), fpr=float(((pred == 1) & (y == 0)).sum() / (y == 0).sum()),
             pr_auc=average_precision_score(y, score))
    return r
