"""Execute the training loop of the stage-1 notebook and the one of src/ on the same tiny RANDOM model (CPU, a few steps) and
compare the weights. It says nothing about model quality; everything is written to a temporary folder.

python tests/verify_loop.py          (about 2 minutes)
"""
import dataclasses
import os
import sys
import tempfile

import torch  # first: on Windows torch fails to load after pandas (WinError 1114)
import numpy as np
import pandas as pd
from torch.utils.data import DataLoader
from transformers import RobertaConfig, RobertaForSequenceClassification

from verify_stage1 import ARMS, RECIPE, check_data, reference, train


class TinyModel:
    """Random weights drawn from the current random state, so both loops must reach this point in the same state."""
    @staticmethod
    def from_pretrained(name, num_labels):
        m = RobertaForSequenceClassification(RobertaConfig(
            vocab_size=50265, hidden_size=32, num_hidden_layers=2, num_attention_heads=2, intermediate_size=64,
            max_position_embeddings=514, type_vocab_size=1, pad_token_id=1, bos_token_id=0, eos_token_id=2, num_labels=num_labels))
        TinyModel.start, TinyModel.model = {k: v.clone() for k, v in m.state_dict().items()}, m
        return m


def execute(call, npz):
    """(first weights, final weights after avg_last3, per-epoch log, metrics, npz arrays)"""
    res, log, _ = call()
    z = np.load(npz)
    return TinyModel.start, {k: v.clone() for k, v in TinyModel.model.state_dict().items()}, log, res, {k: z[k] for k in z.files}


def gap(a, b):
    return max(float((a[k].double() - b[k].double()).abs().max()) for k in a)


def main():
    torch.set_num_threads(1)
    with tempfile.TemporaryDirectory() as t_old, tempfile.TemporaryDirectory() as t_new:
        ref, _ = reference(t_old)
        tok, _, splits, chunks, ctx = check_data(ref)

        # the same small part of the real chunks for both: 64 train chunks (4 steps x 6 epochs), some val/test methods
        def pick(d, v, s):
            return pd.concat([d[d.y != 'SECURE'].head(v), d[d.y == 'SECURE'].head(s)])
        va, te = pick(splits[1], 10, 20), pick(splits[2], 40, 80)
        tr = [c for c in chunks[0] if c[2]][:24] + [c for c in chunks[0] if not c[2]][:40]
        small = [tr] + [[c for c in ch if c[0] in set(d.sample_id)] for ch, d in ((chunks[1], va), (chunks[2], te))]
        parts = (splits[0], va, te)
        ref['DATA'], ref['CHUNKS'] = {'project': parts}, small
        ref['AutoModelForSequenceClassification'] = train.AutoModelForSequenceClassification = TinyModel

        def new(arm, seed, recipe=RECIPE):
            return execute(lambda: train.run_one(arm, seed, parts, small, ctx[arm], tok, recipe, t_new), f'{t_new}/{arm}_seed{seed}.npz')
        worst, moved, same = 0.0, [], True
        for arm, seed in ((ARMS[0], 1), (ARMS[1], 2)):
            a = execute(lambda: ref['run'](arm, seed), f'{t_old}/{arm}_seed{seed}.npz')
            b = new(arm, seed)
            worst = max(worst, gap(a[0], b[0]), gap(a[1], b[1]))
            moved.append(gap(a[0], a[1]))
            same &= a[2] == b[2] and repr(a[3]) == repr(b[3]) and all(np.array_equal(a[4][k], b[4][k]) for k in a[4])
        # tuning: with_test=False must train the same model and give the same validation; the test probabilities go only to
        # the sealed file, and must be exactly those of the normal run
        seal = f'{t_new}/sealed_test.npz'
        c = execute(lambda: train.run_one(ARMS[1], 2, parts, small, ctx[ARMS[1]], tok, RECIPE, t_new, with_test=False, seal_test=seal),
                    f'{t_new}/{ARMS[1]}_seed2.npz')
        with np.load(seal) as z:
            sealed = {k: z[k] for k in z.files}
        no_test = (gap(b[1], c[1]) == 0 and c[2] == b[2] and np.array_equal(b[4]['P_val'], c[4]['P_val']) and set(c[4]) == {'P_val', 'sid_val'}
                   and abs(c[3]['val_pr_auc'] - train.evaluate(b[4]['P_val'], va)['pr_auc']) < 1e-12
                   and not any(k.startswith('test') for k in c[3]))
        same_sealed = set(sealed) == {'P_test', 'sid_test'} and all(np.array_equal(sealed[k], b[4][k]) for k in sealed)
        refused = []
        for bad in ((parts, small, None), ((parts[0], va, None), (small[0], small[1], None), seal)):
            try:
                train.run_one(ARMS[1], 2, bad[0], bad[1], ctx[ARMS[1]], tok, RECIPE, t_new, with_test=False, seal_test=bad[2])
                refused.append(False)
            except AssertionError:
                refused.append(True)
        refused = all(refused)
        # final model: save_model writes the averaged model (labels named); reloaded, it gives the same test probabilities
        before = set(os.listdir(t_new))
        d = execute(lambda: train.run_one(ARMS[1], 2, parts, small, ctx[ARMS[1]], tok, RECIPE, t_new), f'{t_new}/{ARMS[1]}_seed2.npz')
        nothing_saved = set(os.listdir(t_new)) == before and gap(b[1], d[1]) == 0
        folder = f'{t_new}/final'
        e = execute(lambda: train.run_one(ARMS[1], 2, parts, small, ctx[ARMS[1]], tok, RECIPE, t_new, save_model=folder),
                    f'{t_new}/{ARMS[1]}_seed2.npz')
        m = RobertaForSequenceClassification.from_pretrained(folder).eval()
        col = train.make_collate(tok, ctx[ARMS[1]], RECIPE.max_len)
        best = {}
        with torch.no_grad():
            for ids, att, _, sids, _ in DataLoader(small[2], batch_size=64, collate_fn=col):
                for sid, pr in zip(sids, m(input_ids=ids, attention_mask=att).logits.float().softmax(-1).numpy()):
                    if sid not in best or pr[0] < best[sid][0]:
                        best[sid] = pr
        reloaded = np.stack([best[s] for s in te.sample_id])
        saved_ok = (gap(b[1], e[1]) == 0 and np.array_equal(e[4]['P_test'], b[4]['P_test'])
                    and np.abs(reloaded - b[4]['P_test']).max() < 1e-5 and m.config.id2label == dict(enumerate(train.LABELS))
                    and gap(e[1], {k: v for k, v in m.state_dict().items()}) == 0)
        wrong = {k: gap(b[1], new(ARMS[1], 2, dataclasses.replace(RECIPE, **v))[1])
                 for k, v in {'avg_last 1 instead of 3': {'avg_last': 1}, 'lr 2e-5': {'lr': 2e-5}}.items()}
    steps = -(-len(tr) // RECIPE.batch_size) * RECIPE.epochs
    print(f'\n2 runs (control seed 1, semgrep seed 2), {steps} steps each')
    print(f'largest weight difference old vs new loop: {worst:.1e} | training moved the weights by up to {min(moved):.1e}')
    print(f'losses, val PR-AUC, metrics and saved probabilities equal: {same}')
    print('wrong settings are noticed, largest difference:', {k: f'{v:.1e}' for k, v in wrong.items()})
    print(f'with_test=False: same model and validation, no test in the npz or the metrics: {no_test}')
    print(f'   sealed file = the test probabilities of the normal run, nothing else: {same_sealed} | test without seal_test, '
          f'or seal_test without test, refused: {refused}')
    print(f'save_model: the saved model, reloaded, gives the same test probabilities and labels: {saved_ok} | '
          f'without save_model nothing more is written and the model is the same: {nothing_saved}')
    ok = worst == 0 and same and min(moved) > 0 and min(wrong.values()) > 0 and no_test and same_sealed and refused and saved_ok and nothing_saved
    print('PASS' if ok else 'FAIL')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
