"""Fine-tune GraphCodeBERT for one arm and one seed. The model is the average of the last 3 epochs, so nothing is picked
on validation or test. The random calls keep the stage-1 order so the runs can be reproduced."""
import os
import random
import time

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import average_precision_score
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, get_linear_schedule_with_warmup

from ..config import LABELS
from ..eval.metrics import evaluate, evaluate_run
from ..preprocessing import balance_classes


def make_collate(tok, ctx, max_len):
    """[CLS] context [SEP] [SEP] code [SEP]. ctx: {sample_id: token ids}."""
    def collate(batch):
        seqs = [[tok.cls_token_id] + ctx[item[0]] + [tok.sep_token_id] * 2 + item[1] + [tok.sep_token_id] for item in batch]
        longest = max(map(len, seqs))
        assert longest <= max_len
        ids = torch.full((len(batch), longest), tok.pad_token_id)
        att = torch.zeros((len(batch), longest), dtype=torch.long)
        for row, seq in enumerate(seqs):
            ids[row, :len(seq)] = torch.tensor(seq)
            att[row, :len(seq)] = 1
        return (ids, att,
                torch.tensor([item[2] for item in batch]),                       # labels
                [item[0] for item in batch],                                     # sample ids
                torch.tensor([item[3] for item in batch], dtype=torch.float))    # weights
    return collate


def class_weights(ch_tr, device):
    """Class weights for the loss (the 'weights' option)."""
    counts = np.bincount([chunk[2] for chunk in ch_tr], minlength=len(LABELS))
    return torch.tensor(counts.sum() / (len(LABELS) * np.maximum(counts, 1)), dtype=torch.float, device=device)


def run_one(arm, seed, splits, chunks, ctx, tok, recipe, out_dir, with_test=True, seal_test=None, save_model=None):
    """Returns (test metrics, per-epoch log, test probabilities) and saves the probabilities as npz.
    with_test=False is for tuning: only validation is scored, and the test probabilities (if given) are written
    to seal_test without any metric. save_model saves the final model for inference."""
    if not with_test:
        sealed = seal_test is not None
        assert (splits[2] is not None) == sealed and (chunks[2] is not None) == sealed, \
            'with_test=False: give the test split and its chunks only together with seal_test'
    dev = 'cuda' if torch.cuda.is_available() else 'cpu'
    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed); torch.cuda.manual_seed_all(seed)
    (_, va, te), (ch_tr, ch_va, ch_te) = splits, chunks
    ch_tr, cw = balance_classes(ch_tr, recipe, len(LABELS))      # train only
    col = make_collate(tok, ctx, recipe.max_len)
    g = torch.Generator(); g.manual_seed(seed)
    dl_tr = DataLoader(ch_tr, batch_size=recipe.batch_size, shuffle=True, collate_fn=col, generator=g)
    dl_va = DataLoader(ch_va, batch_size=64, collate_fn=col)
    dl_te = DataLoader(ch_te, batch_size=64, collate_fn=col) if ch_te is not None else None
    w = torch.tensor(cw, dtype=torch.float, device=dev)
    model = AutoModelForSequenceClassification.from_pretrained(recipe.model_name, num_labels=len(LABELS)).to(dev)
    opt = torch.optim.AdamW(model.parameters(), lr=recipe.lr, weight_decay=recipe.weight_decay)
    sched = get_linear_schedule_with_warmup(opt, int(recipe.warmup * len(dl_tr) * recipe.epochs), len(dl_tr) * recipe.epochs)
    lossf = torch.nn.CrossEntropyLoss(weight=w, reduction='none')
    scaler = torch.amp.GradScaler('cuda', enabled=dev == 'cuda')

    @torch.no_grad()
    def predict(dl, df):                         # a method = its most vulnerable chunk
        model.eval()
        best = {}
        for ids, att, _, sids, _ in dl:
            with torch.autocast('cuda', dtype=torch.float16, enabled=dev == 'cuda'):
                p = model(input_ids=ids.to(dev), attention_mask=att.to(dev)).logits.float().softmax(-1).cpu().numpy()
            for sid, pr in zip(sids, p):
                if sid not in best or pr[0] < best[sid][0]:
                    best[sid] = pr
        return np.stack([best[s] for s in df['sample_id']])

    log, last = [], []
    for ep in range(recipe.epochs):
        model.train()
        t0 = time.time()
        tot = n = 0
        for ids, att, y, _, sw in dl_tr:
            opt.zero_grad()
            with torch.autocast('cuda', dtype=torch.float16, enabled=dev == 'cuda'):
                lv = lossf(model(input_ids=ids.to(dev), attention_mask=att.to(dev)).logits.float(), y.to(dev))
                sw = sw.to(dev)
                loss = (lv * sw).sum() / (w[y.to(dev)] * sw).sum()
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(opt)
            scaler.update()
            sched.step()
            tot += loss.item()
            n += 1
        Pv = predict(dl_va, va)                  # only logged, never used to choose
        sel = average_precision_score((va.yi.values != 0).astype(int), 1 - Pv[:, 0])
        log.append({'arm': arm, 'seed': seed, 'epoch': ep + 1, 'train_loss': tot / n, 'val_pr_auc': sel})
        print(f'   {arm} seed {seed} epoch {ep + 1}: loss {tot / n:.3f} | val PR-AUC {sel:.3f} | '
              f'{(time.time() - t0) / 60:.1f} min', flush=True)
        if ep >= recipe.epochs - recipe.avg_last:
            last.append({k: v.detach().cpu().clone() for k, v in model.state_dict().items()})
    avg = {k: (sum(s[k].float() for s in last) / len(last)).to(last[0][k].dtype) for k in last[0]}
    model.load_state_dict(avg)
    if save_model is not None:                   # saving does not change the run
        model.config.id2label, model.config.label2id = dict(enumerate(LABELS)), {l: i for i, l in enumerate(LABELS)}
        model.save_pretrained(save_model)
    if not with_test:
        Pv, Pt = predict(dl_va, va), None
        np.savez(f'{out_dir}/{arm}_seed{seed}.npz', P_val=Pv, sid_val=va.sample_id.values.astype(str))
        if seal_test is not None:                # sealed: written, never scored
            np.savez(seal_test, P_test=predict(dl_te, te), sid_test=te.sample_id.values.astype(str))
        res = {'arm': arm, 'seed': seed, **{f'val_{k}': v for k, v in evaluate(Pv, va).items()}}
        del model, opt, last, avg
        torch.cuda.empty_cache()
        return res, log, Pt
    Pv, Pt = predict(dl_va, va), predict(dl_te, te)
    np.savez(f'{out_dir}/{arm}_seed{seed}.npz', P_val=Pv, sid_val=va.sample_id.values.astype(str),
             P_test=Pt, sid_test=te.sample_id.values.astype(str))
    res = {'arm': arm, 'seed': seed, **evaluate_run(Pv, Pt, va, te)}
    del model, opt, last, avg
    torch.cuda.empty_cache()
    return res, log, Pt


def run_all(contexts, splits, chunks, tok, recipe, out_dir):
    """Every seed x every arm. The results are saved after every run, so a stopped session loses only one run."""
    os.makedirs(out_dir, exist_ok=True)
    runs, logs, probs = [], [], {}
    for seed in recipe.seeds:
        for arm, ctx in contexts.items():
            t0 = time.time()
            r, log, probs[arm, seed] = run_one(arm, seed, splits, chunks, ctx, tok, recipe, out_dir)
            runs.append(r)
            logs += log
            print(f"{arm} seed {seed}: PR {r['pr_auc']:.3f} | ROC {r['roc_auc']:.3f} | F1 {r['binary_f1']:.3f} | "
                  f"FPR {r['fpr_secure']:.3f} | pair {r['pair_acc']:.3f} | {(time.time() - t0) / 60:.1f} min", flush=True)
            pd.DataFrame(runs).to_csv(f'{out_dir}/runs.csv', index=False)
            pd.DataFrame(logs).to_csv(f'{out_dir}/epochs.csv', index=False)
    return runs, probs
