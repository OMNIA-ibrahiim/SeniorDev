"""Tuning on v2, phases A-D (docs/TUNING_V2.md). Every choice uses the validation PR-AUC only.
Test probabilities are saved sealed and can't be read before decision.json exists, so the test can't leak into a choice."""
import dataclasses
import glob
import json
import os
import re
import shutil
import time

import numpy as np
import pandas as pd

from . import train
from ..data import chunking, prepare
from ..eval import report
from ..eval.metrics import evaluate, evaluate_run

LRS, EPOCHS, SEEDS = (1e-5, 2e-5, 3e-5), (4, 6), (1, 2, 3)
CURRENT = 'lr1e-05_ep6'                                  # the stage-1 recipe
METRIC = 'val_pr_auc'
VARIANTS = {'_oversample': {'balance': 'oversample'}, '_srcbal': {'source_balance': True}}
RUNS_CSV, EPOCHS_CSV, DECISION, BASE, SEALED = 'tune_runs.csv', 'tune_epochs.csv', 'decision.json', 'baseline_v2', 'sealed'
WAIT = {'B': 'waiting for all of A', 'C': 'waiting for all of A and B', 'D': 'waiting for all of C (the decision)'}


# --- names of configs and runs ---
def config_name(lr, epochs):
    return f'lr{lr:.0e}_ep{epochs}'


PHASE_A = [config_name(lr, ep) for lr in LRS for ep in EPOCHS]


def overrides(config):
    """'lr2e-05_ep4_oversample' -> {'lr': 2e-05, 'epochs': 4, 'balance': 'oversample'}"""
    match = re.fullmatch(r'lr([0-9.e+-]+)_ep(\d+)(_oversample|_srcbal)?', config)
    if not match:
        raise ValueError(f'unknown config {config!r}')
    out = {'lr': float(match.group(1)), 'epochs': int(match.group(2))}
    out.update(VARIANTS.get(match.group(3) or '', {}))
    return out


def parse(run_id):
    """-> (is a phase-D test run, config, seed)"""
    match = re.fullmatch(r'(test_)?(.+)_s(\d)', run_id)
    if not match:
        raise ValueError(f'unknown run {run_id!r}: expected <config>_s<seed>, e.g. lr2e-05_ep4_s1')
    overrides(match.group(2))
    return bool(match.group(1)), match.group(2), int(match.group(3))


def phase_of(run_id):
    is_test, config, seed = parse(run_id)
    return 'D' if is_test else ('A' if seed == 1 and config in PHASE_A else 'B' if seed == 1 else 'C')


# --- the plan: which runs each phase has, and the decision ---
def _score(done, config, seed):
    row = done[done.run_id == f'{config}_s{seed}']
    return float(row[METRIC].iloc[0]) if len(row) else None


def _rank(done, configs):
    """Best val PR-AUC of seed 1 first; on a tie the current config first, then by name."""
    return sorted(configs, key=lambda c: (-_score(done, c, 1), c != CURRENT, c))


def _stages(done):
    """Which runs each phase has, given what is saved so far."""
    has = set(done.run_id)
    stages = {'A': [f'{config}_s1' for config in PHASE_A], 'B': None, 'C': None, 'top': None, 'all_c': False}
    if not all(run in has for run in stages['A']):
        return stages
    b_cfg = [_rank(done, PHASE_A)[0] + variant for variant in VARIANTS]
    stages['B'] = [f'{config}_s1' for config in b_cfg]
    if not all(run in has for run in stages['B']):
        return stages
    stages['top'] = _rank(done, PHASE_A + b_cfg)[:2]
    stages['C'] = [f'{config}_s{seed}'
                   for config in stages['top'] + ([CURRENT] if CURRENT not in stages['top'] else [])
                   for seed in SEEDS[1:]]
    stages['all_c'] = all(run in has for run in stages['C'])
    return stages


def decision(done):
    """The decision, from validation only; None until every run of phase C is saved."""
    stages = _stages(done)
    if not stages['all_c']:
        return None
    stats = {}
    for c in dict.fromkeys(stages['top'] + [CURRENT]):
        vals = pd.Series([_score(done, c, seed) for seed in SEEDS])
        stats[c] = {'seeds': [round(val, 6) for val in vals], 'mean': float(vals.mean()), 'std': float(vals.std())}
    challenger = max([c for c in stages['top'] if c != CURRENT], key=lambda c: stats[c]['mean'])
    threshold = stats[CURRENT]['mean'] + 2 * stats[CURRENT]['std']
    win = stats[challenger]['mean'] > threshold
    return {'winner': challenger if win else CURRENT, 'current': CURRENT, 'challenger': challenger,
            'threshold': threshold, 'rule': 'challenger mean val PR-AUC > current mean + 2 x std(current), seeds 1-3',
            'challenger_wins': bool(win), 'top_two_seed1': stages['top'], 'val_pr_auc': stats,
            'recipe': overrides(challenger if win else CURRENT)}


def plan(done):
    """{phase: (runs or None, why it waits)}."""
    stages = _stages(done)
    dec = decision(done)
    return {'A': (stages['A'], ''),
            'B': (stages['B'], '' if stages['B'] else WAIT['B']),
            'C': (stages['C'], '' if stages['C'] else WAIT['C']),
            'D': ([f'test_{dec["winner"]}_s{seed}' for seed in SEEDS], '') if dec else (None, WAIT['D'])}


def _wanted(RUNS, done):
    the_plan, out = plan(done), []
    for item in RUNS:
        if item in the_plan:
            out += the_plan[item][0] or []
        else:
            parse(item)
            out += [item] if any(item in (runs or []) for runs, _ in the_plan.values()) else []
    return list(dict.fromkeys(out))


def next_run(RUNS, done):
    """The next run of RUNS that is allowed now and not saved yet, or None."""
    return next((r for r in _wanted(RUNS, done) if r not in set(done.run_id)), None)


def status(done, RUNS=(), where=()):
    """One line per phase, plus the state of every run in RUNS. Sealed files are only located, never opened."""
    has, the_plan, rows = set(done.run_id), plan(done), []
    for phase, (runs, why) in the_plan.items():
        rows.append({'phase': phase, 'saved': f'{sum(run in has for run in runs)} of {len(runs)}' if runs else '-',
                     'state': why or ('done' if all(run in has for run in runs) else 'ready'),
                     'runs': ' '.join(run + (' (saved)' if run in has else '') for run in runs) if runs else ''})
    text = pd.DataFrame(rows).to_string(index=False)
    if the_plan['D'][0] and where:
        for run in the_plan['D'][0]:
            if run not in has:
                found = (find_sealed(run[len('test_'):], where)
                         and find_file(f"{run[len('test_'):].rsplit('_s', 1)[0]}_seed{run[-1]}.npz", where))
                text += f'\n  {run}: ' + ('sealed test predictions found (no training)' if found
                                          else 'sealed file NOT found -> will be trained')
    asked = [run_id for run_id in RUNS if run_id not in the_plan]
    for run_id in asked:
        text += f'\n  {run_id}: ' + ('saved' if run_id in has
                                     else 'ready' if run_id in _wanted([run_id], done)
                                     else 'not in the plan yet (its phase is waiting)')
    return text


# --- saved runs: collect them from earlier sessions, find the sealed test files ---
def _read(path):
    try:
        return pd.read_csv(path)
    except (FileNotFoundError, pd.errors.EmptyDataError):
        return pd.DataFrame()


def _cat(frames):
    frames = [f for f in frames if len(f)]
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def load_done(folders, out):
    """Collects the runs of earlier sessions into `out`, so each session's output holds everything done so far."""
    os.makedirs(f'{out}/{BASE}', exist_ok=True)
    runs, eps = [_read(f'{out}/{RUNS_CSV}')], [_read(f'{out}/{EPOCHS_CSV}')]
    for folder in folders:
        for path in glob.glob(f'{folder}/**/{RUNS_CSV}', recursive=True):
            src = os.path.dirname(path)
            if os.path.abspath(src) == os.path.abspath(out):
                continue
            runs.append(_read(path))
            eps.append(_read(os.path.join(src, EPOCHS_CSV)))
            for sub in ('', BASE):
                for npz in glob.glob(os.path.join(src, sub, '*.npz')):
                    dst = os.path.join(out, sub, os.path.basename(npz))
                    if not os.path.exists(dst):
                        shutil.copy(npz, dst)
    done = _cat(runs)
    done = done.drop_duplicates('run_id', keep='first') if len(done) else pd.DataFrame(columns=['run_id', 'phase', METRIC])
    epochs = _cat(eps)
    epochs = epochs.drop_duplicates(['run_id', 'epoch'], keep='first') if len(epochs) else epochs
    done.to_csv(f'{out}/{RUNS_CSV}', index=False)
    epochs.to_csv(f'{out}/{EPOCHS_CSV}', index=False)
    return done.reset_index(drop=True)


def find_file(name, where):
    """First path of `name` under `where` (only located, never opened)."""
    for folder in where:
        hits = sorted(glob.glob(f'{folder}/**/{name}', recursive=True))
        if hits:
            return hits[0]
    return None


def find_sealed(run_id, where):
    return find_file(f'{SEALED}/{run_id}_test.npz', where)


def read_sealed(path, out):
    """The ONLY reader of sealed test probabilities: it stops unless decision.json is saved in `out`."""
    assert os.path.exists(f'{out}/{DECISION}'), f'{path}: sealed test predictions are read only after {DECISION} is saved'
    with np.load(path) as npz:
        return npz['P_test'], npz['sid_test']


def _from_sealed(run_id, config, seed, va, te, out, where):
    """Phase D without training: reuse the winner's sealed test probabilities."""
    sealed, valz = find_sealed(f'{config}_s{seed}', where), find_file(f'{config}_seed{seed}.npz', where)
    if not (sealed and valz):
        print(f'{run_id}: sealed test predictions {"found" if sealed else "NOT found"}, validation npz '
              f'{"found" if valz else "NOT found"} -> this seed is trained again', flush=True)
        return None
    P_test, sid_t = read_sealed(sealed, out)
    with np.load(valz) as npz:
        P_val, sid_v = npz['P_val'], npz['sid_val']
    assert list(sid_t) == list(te.sample_id.astype(str)) and list(sid_v) == list(va.sample_id.astype(str)), 'other methods'
    np.savez(f'{out}/{BASE}/control_seed{seed}.npz', P_val=P_val, sid_val=sid_v, P_test=P_test, sid_test=sid_t)
    return P_val, evaluate_run(P_val, P_test, va, te)


# --- one run ---
def run(run_id, done, df, splits, chunks, ctx, tok, base, out, inputs=()):
    """One run, saved at once. A-C are scored on validation only; D runs only for the winner, after the decision."""
    is_test, config, seed = parse(run_id)
    if is_test:
        dec = decision(done)
        assert dec is not None and config == dec['winner'], \
            f'{run_id}: the test is used only for the winner, after the decision'
        json.dump(dec, open(f'{out}/{DECISION}', 'w'), indent=1)
    assert run_id in _wanted([phase_of(run_id)], done), f'{run_id} is not allowed now: {plan(done)[phase_of(run_id)][1]}'
    recipe = dataclasses.replace(base, **overrides(config), seeds=(seed,))
    (tr, va, te), (ch_tr, ch_va, ch_te) = splits, chunks
    if recipe.source_balance:                     # the weights change, so the train chunks must be rebuilt
        tr = prepare.make_splits(df, recipe)[0]
        ch_tr = chunking.build_chunks(tok, tr, True, recipe)
    start = time.time()
    from_sealed = False
    if is_test:
        os.makedirs(f'{out}/{BASE}', exist_ok=True)
        got = _from_sealed(run_id, config, seed, va, te, out, [out, *inputs])
        if got is not None:
            (P_val, res), log, from_sealed = got, [], True
        else:
            res, log, _ = train.run_one('control', seed, (tr, va, te), (ch_tr, ch_va, ch_te), ctx, tok, recipe,
                                        f'{out}/{BASE}')
            with np.load(f'{out}/{BASE}/control_seed{seed}.npz') as npz:
                P_val = npz['P_val']
        metrics = {**{f'val_{key}': value for key, value in evaluate(P_val, va).items()},
                   **{f'test_{key}': value for key, value in res.items() if key not in ('arm', 'seed')}}
    else:
        os.makedirs(f'{out}/{SEALED}', exist_ok=True)
        res, log, _ = train.run_one(config, seed, (tr, va, te), (ch_tr, ch_va, ch_te), ctx, tok, recipe, out,
                                    with_test=False, seal_test=f'{out}/{SEALED}/{run_id}_test.npz')
        metrics = {key: value for key, value in res.items() if key.startswith('val_')}
    row = {'run_id': run_id, 'phase': phase_of(run_id), 'config': config, 'seed': seed,
           'lr': recipe.lr, 'epochs': recipe.epochs,
           'balance': recipe.balance, 'source_balance': recipe.source_balance, 'from_sealed': from_sealed,
           'minutes': round((time.time() - start) / 60, 1), **metrics}
    done = _cat([done, pd.DataFrame([row])])
    done.to_csv(f'{out}/{RUNS_CSV}', index=False)
    epochs = _cat([_read(f'{out}/{EPOCHS_CSV}'), pd.DataFrame([{**epoch, 'run_id': run_id} for epoch in log])])
    epochs.to_csv(f'{out}/{EPOCHS_CSV}', index=False)
    print(f'saved {run_id}: val PR-AUC {row[METRIC]:.3f} | {row["minutes"]} min', flush=True)
    return done


# --- tables ---
def val_table(done):
    """Validation PR-AUC of every config of phases A-C (no test numbers)."""
    rows = done[done.phase.isin(['A', 'B', 'C'])]
    if not len(rows):
        return pd.DataFrame()
    table = rows.pivot_table(index='config', columns='seed', values=METRIC)
    table.columns = [f'seed {col}' for col in table.columns]
    table['mean'], table['std'], table['seeds'] = table.mean(1), table.std(1), table.notna().sum(1)
    return table.sort_values('mean', ascending=False).round(4).reset_index()


def summary(done, out):
    """Validation table and decision; the test table only after all 3 runs of phase D."""
    print(status(done))
    print('\nvalidation PR-AUC (the only number used for choosing):')
    print(val_table(done).to_string(index=False))
    dec = decision(done)
    if dec is None:
        print('\nno decision yet: phase C is not complete')
        return None
    json.dump(dec, open(f'{out}/{DECISION}', 'w'), indent=1)
    print(f"\ndecision: challenger {dec['challenger']} mean {dec['val_pr_auc'][dec['challenger']]['mean']:.4f} vs threshold "
          f"{dec['threshold']:.4f} (current {CURRENT} mean {dec['val_pr_auc'][CURRENT]['mean']:.4f} + 2 x std "
          f"{dec['val_pr_auc'][CURRENT]['std']:.4f}) -> WINNER {dec['winner']}")
    phase_d = done[done.phase == 'D']
    if len(phase_d) < len(SEEDS):
        print(f'\ntest: {len(phase_d)} of {len(SEEDS)} runs of phase D saved; the test table is printed when all are saved')
        return None
    runs_df = (phase_d[['seed'] + [c for c in phase_d.columns if c.startswith('test_')]]
               .rename(columns=lambda c: c.replace('test_', '', 1)))
    runs_df.insert(0, 'arm', 'control')
    runs_df.to_csv(f'{out}/{BASE}/runs.csv', index=False)
    epochs = _read(f'{out}/{EPOCHS_CSV}')
    # a run read from the sealed file keeps the epochs of the run that made it
    src = [run[len('test_'):] if bool(sealed) else run
           for run, sealed in zip(phase_d.run_id, phase_d.from_sealed.fillna(False))]
    epochs[epochs.run_id.isin(src)].to_csv(f'{out}/{BASE}/epochs.csv', index=False)
    json.dump({'config': dec['winner'], 'recipe': dec['recipe']}, open(f'{out}/{BASE}/recipe.json', 'w'), indent=1)
    table = report.headline(runs_df.to_dict('records'))
    extra = pd.DataFrame([{'metric': metric, 'control': report._ms(runs_df[metric])}
                          for metric in ('pr_auc', 'roc_auc', 'strat_auc', 'pair_acc')])
    table = pd.concat([extra, table], ignore_index=True)
    table.to_csv(f'{out}/{BASE}/headline.csv', index=False)
    print(f"\nTEST, baseline v2 = {dec['winner']}, seeds {list(SEEDS)} (mean +/- std):")
    print(table.to_string(index=False))
    return table
