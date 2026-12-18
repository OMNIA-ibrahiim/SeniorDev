"""Reads baseline v2 (control of the tuning, phase D, docs/TUNING_V2.md) from its attached output.
It stops before training if the config, the seeds, the methods or the saved metrics differ."""
import glob
import json
import os

import numpy as np
import pandas as pd

from ..config import DATASETS
from .metrics import evaluate_run

BASE = DATASETS['v2']['baseline']
SEEDS = (1, 2, 3)
# these two depend on the stage's has_finding (all False in phase D), so they are recomputed
DEPENDS_ON_STAGE = ('pr_auc_no_finding', 'f1_no_finding')


def find(folders):
    """The baseline_v2/ folder; it must be attached exactly once."""
    hits = sorted({os.path.dirname(p) for f in folders
                   for p in glob.glob(f'{f}/**/baseline_v2/recipe.json', recursive=True)})
    assert len(hits) == 1, f'attach the output of the tuning session of phase D once (baseline_v2/); found: {hits}'
    return hits[0]


def check_recipe(folder, recipe):
    """The baseline must have been trained with the same recipe."""
    from ..model.tune import overrides
    info = json.load(open(f'{folder}/recipe.json', encoding='utf-8'))
    assert info['config'] == BASE['config'], f"the baseline is {info['config']}, expected {BASE['config']}"
    changes = overrides(info['config'])
    differ = {k: (v, getattr(recipe, k)) for k, v in changes.items() if getattr(recipe, k) != v}
    assert not differ and recipe.balance == 'weights' and not recipe.source_balance, \
        f'the recipe is not the baseline one: {differ}'
    return info


def load(folders, splits, recipe):
    """-> (runs, probs, folder). The metrics are recomputed from the saved probabilities with this stage's has_finding."""
    folder = find(folders)
    check_recipe(folder, recipe)
    _, va, te = splits
    saved = pd.read_csv(f'{folder}/runs.csv').set_index('seed')
    assert sorted(saved.index) == list(SEEDS) and set(recipe.seeds) == set(SEEDS), f'seeds {sorted(saved.index)}'
    runs, probs = [], {}
    for seed in SEEDS:
        with np.load(f'{folder}/control_seed{seed}.npz', allow_pickle=False) as npz:
            P_val, P_test, sid_val, sid_test = npz['P_val'], npz['P_test'], list(npz['sid_val']), list(npz['sid_test'])
        assert sid_val == list(va.sample_id.astype(str)) and sid_test == list(te.sample_id.astype(str)), \
            f'seed {seed}: other methods or order'
        res = evaluate_run(P_val, P_test, va, te)
        gap = max(abs(res[metric] - saved.loc[seed, metric])
                  for metric in res if metric in saved.columns and metric not in DEPENDS_ON_STAGE)
        assert gap < 1e-9, f'seed {seed}: the saved metrics differ from those of its probabilities ({gap})'
        runs.append({'arm': 'control', 'seed': seed, **res})
        probs['control', seed] = P_test
    return runs, probs, folder
