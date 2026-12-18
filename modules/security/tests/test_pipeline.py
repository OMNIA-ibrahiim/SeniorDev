"""Fast checks on small made-up data: no download, no GPU, no training. Run: python tests/test_pipeline.py
The proof on the real data is tests/verify_stage1.py."""
import json
import re
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import torch  # first: on Windows torch fails to load after pandas (WinError 1114)
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from seniordev_sec import context                                                   # noqa: E402
from seniordev_sec.config import EXPECTED_COUNTS, Recipe                            # noqa: E402
from seniordev_sec.data.chunking import build_chunks, chunk_method, vuln_rel_lines  # noqa: E402
from seniordev_sec.data.load import load_clean                                      # noqa: E402
from seniordev_sec.data.prepare import add_features, is_trivial, make_splits        # noqa: E402
from seniordev_sec.eval.metrics import evaluate, strat_auc                          # noqa: E402
from seniordev_sec.eval.report import compare                                       # noqa: E402
from seniordev_sec.model.train import class_weights, make_collate                   # noqa: E402
from seniordev_sec.preprocessing import balance_classes, weighted_vulnerable_share  # noqa: E402
from seniordev_sec.data.prepare import v2_prepare                                   # noqa: E402
from seniordev_sec.model import tune                                                # noqa: E402

SMALL = Recipe(max_len=60, ctx_budget=16, overlap=10)


class FakeTok:
    """Whitespace tokenizer with offsets."""
    sep_token_id, cls_token_id, pad_token_id = 2, 0, 1

    def __call__(self, text, add_special_tokens=False, return_offsets_mapping=False):
        spans = [m.span() for m in re.finditer(r'\S+', text)]
        out = {'input_ids': [10 + sum(map(ord, text[s:e])) % 1000 for s, e in spans]}
        if return_offsets_mapping:
            out['offset_mapping'] = spans
        return out


def make_file(folder):
    """A small file with the columns of final_dataset_clean.jsonl. Returns (path, its counts)."""
    rng, rows, cwes = np.random.default_rng(0), [], ['CWE-89', 'CWE-79', 'CWE-78', 'CWE-22']
    for k in range(120):
        split = 'test' if k < 24 else 'val' if k < 40 else 'train'
        body = '\n'.join(f'  String q{i} = "SELECT " + p{i};' for i in range(rng.integers(3, 60)))
        code = f'public void run{k}(String p) {{\n{body}\n  exec(q0);\n}}'
        base = {'source': 'megavul', 'pair_id': f'p{k}', 'project': f'r{k % 9}', 'split': split, 'start_line': 2}
        rows += [{**base, 'sample_id': f'v{k}', 'code': code, 'cls': cwes[k % 4], 'secure_kind': None, 'vulnerable_lines': [2, 3]},
                 {**base, 'sample_id': f'f{k}', 'code': code.replace('exec(q0)', 'safe(q0)'), 'cls': 'SECURE', 'secure_kind': 'patched', 'vulnerable_lines': None},
                 {**base, 'sample_id': f's{k}', 'pair_id': None, 'code': f'int f{k}(int a) {{\n return a + {k};\n}}', 'cls': 'SECURE', 'secure_kind': 'unchanged', 'vulnerable_lines': []}]
    rows.append({**rows[-3], 'sample_id': 'triv', 'code': 'public X then() {\n return thenMono;\n}'})
    path = Path(folder) / 'data.jsonl'
    path.write_text('\n'.join(map(json.dumps, rows)), encoding='utf-8')
    counts = {s: [sum(r['split'] == s for r in rows), sum(r['split'] == s and r['cls'] != 'SECURE' for r in rows)] for s in ('train', 'val', 'test')}
    return path, counts


def get_splits():
    with tempfile.TemporaryDirectory() as tmp:
        path, counts = make_file(tmp)
        df = add_features(load_clean(path, counts), FakeTok())
    return df, make_splits(df, SMALL)


def test_recipe_is_stage1():
    r = Recipe()
    assert (r.window, r.stride, r.ctx_budget, r.max_secure_chunks) == (444, 318, 64, 8)
    assert (r.max_weight, r.lr, r.epochs, r.avg_last, r.batch_size, r.seeds) == (4.0, 1e-5, 6, 3, 16, (1, 2, 3))


def test_wrong_data_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        path, _ = make_file(tmp)
        try:
            load_clean(path)                     # the real counts are expected by default
        except ValueError as e:
            assert str(EXPECTED_COUNTS) in str(e)
        else:
            raise AssertionError('a wrong dataset was accepted')


def test_trivial():
    assert is_trivial('@Override\n public Mono<Void> then() {\n return thenMono;\n }')
    assert is_trivial('public P(A a) {\n Preconditions.checkNotNull(a);\n this.a = a;\n }')
    assert not is_trivial('public URL t(String n) {\n return cl.getResource(root + n);\n }')
    assert not is_trivial('void s(EnumSet<F> m) {\n m.add(F.BLOB);\n }')


def test_v2_touches_train_only():
    df, (tr, va, te) = get_splits()
    assert 'triv' in set(df.sample_id) and 'triv' not in set(tr.sample_id)
    assert len(va) == (df.split == 'val').sum() and len(te) == (df.split == 'test').sum()
    assert (va.w == 1).all() and (te.w == 1).all() and (tr[tr.y != 'SECURE'].w == 1).all()
    sec = tr[tr.y == 'SECURE']
    assert abs(sec.w.mean() - 1) < 1e-9
    target = tr[tr.y != 'SECURE'].ntok.mean()
    assert abs(np.average(sec.ntok, weights=sec.w) - target) < abs(sec.ntok.mean() - target)


def test_vulnerable_lines_are_inside_the_method():
    """The position in the source file (2 here) must never be subtracted from the lines."""
    df, _ = get_splits()
    r = next(df[df.y != 'SECURE'].itertuples())
    assert r.file_start_line == 2 and vuln_rel_lines(r) == [1, 2]


def test_chunks():
    _, (tr, _, te) = get_splits()
    tok, code = FakeTok(), '\n'.join(f'w{i} x' for i in range(100))
    ch = chunk_method(tok, code, [99], SMALL.window, SMALL.stride)
    assert all(len(ids) <= SMALL.window for ids, _ in ch) and [hit for _, hit in ch] == [False] * (len(ch) - 1) + [True]
    assert ch[-1][0] == tok(code)['input_ids'][-SMALL.window:]
    assert set(c[0] for c in build_chunks(tok, te, False, SMALL)) == set(te.sample_id)
    per = pd.Series([c[0] for c in build_chunks(tok, tr, True, SMALL) if c[2] == 0]).value_counts()
    assert per.max() <= SMALL.max_secure_chunks


def test_context_and_input_format():
    df, (tr, _, _) = get_splits()
    tok, sid = FakeTok(), tr.sample_id.iloc[0]
    ctrl = context.control_context(tok, df.sample_id)
    sem = context.semgrep_context(tok, df, {sid: [[2, 'CWE-89'], [2, 'CWE-89'], [3, 'CWE-79'], [4, 'CWE-22']]}, SMALL)
    context.check_context(sem, df, SMALL)
    assert sem[sid] != ctrl[sid] and all(sem[s] == ctrl[s] for s in df.sample_id if s != sid)
    chunks = build_chunks(tok, tr, True, SMALL)
    ids, att, y, sids, w = make_collate(tok, sem, SMALL.max_len)(chunks[:4])
    n = int(att[0].sum())
    assert ids[0, :n].tolist() == [0] + sem[sids[0]] + [2, 2] + chunks[0][1] + [2] and ids.shape[1] <= SMALL.max_len
    assert (ids[0, n:] == tok.pad_token_id).all() and y.dtype == torch.long and w.dtype == torch.float
    cw = class_weights(chunks, 'cpu')
    assert len(cw) == 5 and cw[0] < cw[1:].min()


def test_metrics_and_comparison():
    _, (_, _, te) = get_splits()
    y, rng = (te.yi.values != 0).astype(int), np.random.default_rng(1)
    P = np.zeros((len(te), 5))
    P[np.arange(len(te)), np.where(y == 1, te.yi, 1)] = 0.45 * y + rng.random(len(te)) * 0.5
    P[:, 0] = 1 - P.sum(1)
    m = evaluate(P, te)
    assert 0.5 < m['roc_auc'] <= 1 and 0.5 < m['pair_acc'] <= 1 and 'accuracy' not in m
    assert abs(strat_auc(y, te.ntok.values, te.ntok.values) - 0.5) < 0.2
    extra = {'f1_at_val_thr': 0.3, 'pr_auc_no_finding': 0.3, 'f1_no_finding': 0.3}

    def verdict(gains, metric='pr_auc'):
        runs = [{**m, **extra, 'arm': a, 'seed': s, 'pr_auc': 0.3 + (g if a == 'new' else 0)} for a in ('old', 'new') for s, g in zip((1, 2, 3), gains)]
        return compare(runs, 'old', 'new').set_index('metric').loc[metric, 'real gain?']
    assert verdict([0.05, 0.05, 0.05]) == 'YES'
    assert verdict([0.20, 0.20, -0.01]) == 'no'          # not on every seed
    assert verdict([0.02, 0.02, 0.02]) == 'no'           # below the noise floor
    assert verdict([0.05, 0.05, 0.05], 'roc_auc') == ''  # not a main metric: no verdict
    try:
        compare([SimpleNamespace(arm='old', seed=1).__dict__], 'old', 'new')
    except ValueError:
        pass
    else:
        raise AssertionError('arms with different seeds were compared')


def test_class_balancing():
    """Step 7: 'weights' changes no chunk and gives the stage-1 class weights; 'oversample' repeats the small classes only."""
    rows = [(f's{i}', [i], y, 1.0) for i, y in enumerate([0] * 40 + [1] * 10 + [2] * 3 + [3] * 1 + [4] * 20)]
    out, w = balance_classes(rows, Recipe())
    assert out is rows and np.allclose(w, class_weights(rows, 'cpu').numpy())
    out, w = balance_classes(rows, Recipe(balance='oversample', oversample_cap=4))
    n = np.bincount([c[2] for c in out], minlength=5)
    assert n.tolist() == [40, 40, 12, 4, 40]            # factors 1, 4, 4 (cap), 4 (cap), 2
    assert all(out.count(c) == {0: 1, 1: 4, 2: 4, 3: 4, 4: 2}[c[2]] for c in rows)
    assert np.allclose(w, n.sum() / (5 * n)) and w[0] == w[1] and w[3] > w[2] > w[0]
    try:
        balance_classes(rows, Recipe(balance='smote'))
    except ValueError:
        pass
    else:
        raise AssertionError('an unknown balancing option was accepted')


def test_source_balancing():
    """Step 5b: off by default (only the length weights); on: the same weighted share of vulnerable methods in every source."""
    import dataclasses
    df, _ = get_splits()
    df = df.copy()
    df['source'] = np.random.default_rng(3).choice(['javavulbench', 'megavul', 'cvefixes'], len(df), p=[0.5, 0.3, 0.2])
    df.loc[(df.source == 'cvefixes') & (df.y == 'SECURE'), 'source'] = 'megavul'
    df.loc[df.sample_id.isin(['s100', 's101', 's102']), 'source'] = 'cvefixes'
    off, on = make_splits(df, SMALL), make_splits(df, dataclasses.replace(SMALL, source_balance=True))
    assert off[0].w.tolist() == v2_prepare(df[df.split == 'train'], SMALL).w.tolist()
    before, after = weighted_vulnerable_share(off[0]), weighted_vulnerable_share(on[0])
    assert max(before.values()) - min(before.values()) > 0.2 and max(after.values()) - min(after.values()) < 1e-9
    sec = on[0].y == 'SECURE'
    assert (on[0].w[~sec] == 1).all() and abs(on[0].w[sec].mean() - 1) < 1e-9
    assert on[1].equals(off[1]) and on[2].equals(off[2])


def test_tuning_plan_and_decision():
    """Phases wait for each other, C adds the current config, the 2 x std rule, ties keep the current config."""
    def rows(scores):
        return pd.DataFrame([{'run_id': r, 'phase': tune.phase_of(r), tune.METRIC: v} for r, v in scores.items()])
    S = {f'{c}_s1': v for c, v in zip(tune.PHASE_A, [0.25, 0.22, 0.24, 0.30, 0.20, 0.26])}
    assert tune.CURRENT == 'lr1e-05_ep6' and tune.overrides('lr2e-05_ep4_oversample') == {'lr': 2e-05, 'epochs': 4, 'balance': 'oversample'}
    for bad in ('lr2e-05_s1', 'lr2e-05_ep4_smote_s1'):
        try:
            tune.parse(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f'{bad} was accepted')
    part = rows(dict(list(S.items())[:5]))
    assert tune.plan(part)['B'][0] is None and tune.next_run(['B', 'C', 'D'], part) is None
    assert tune.next_run(['A'], part) == 'lr3e-05_ep6_s1'
    S.update({'lr2e-05_ep6_oversample_s1': 0.31, 'lr2e-05_ep6_srcbal_s1': 0.10})     # best of A = lr2e-05_ep6
    assert tune.plan(rows(S))['B'][0] == ['lr2e-05_ep6_oversample_s1', 'lr2e-05_ep6_srcbal_s1']
    C = tune.plan(rows(S))['C'][0]
    assert C == [f'{c}_s{k}' for c in ('lr2e-05_ep6_oversample', 'lr2e-05_ep6', 'lr1e-05_ep6') for k in (2, 3)]
    assert tune.decision(rows(S)) is None and tune.plan(rows(S))['D'][0] is None
    win = {**S, **dict(zip(C, [0.31, 0.32, 0.29, 0.30, 0.251, 0.252]))}
    d = tune.decision(rows(win))
    assert d['challenger'] == 'lr2e-05_ep6_oversample' and d['winner'] == 'lr2e-05_ep6_oversample' and d['challenger_wins']
    assert tune.plan(rows(win))['D'][0] == [f'test_lr2e-05_ep6_oversample_s{k}' for k in (1, 2, 3)]
    noisy = {**win, 'lr1e-05_ep6_s2': 0.45, 'lr1e-05_ep6_s3': 0.02}            # same means, a large std for the current config
    assert tune.decision(rows(noisy))['winner'] == tune.CURRENT
    tie = {f'{c}_s1': 0.25 for c in tune.PHASE_A}                               # all equal: the current config ranks first
    assert tune._rank(rows(tie), tune.PHASE_A)[0] == tune.CURRENT
    tie.update({r: 0.25 for r in tune.plan(rows(tie))['B'][0]})
    assert list(tie)[-2:] == ['lr1e-05_ep6_oversample_s1', 'lr1e-05_ep6_srcbal_s1']
    tie.update({r: 0.25 for r in tune.plan(rows(tie))['C'][0]})
    d = tune.decision(rows(tie))
    assert d['top_two_seed1'][0] == tune.CURRENT and d['winner'] == tune.CURRENT and not d['challenger_wins']


def test_move_findings():
    """Findings on clean lines -> v2 lines with orig_lines; a finding on a removed comment / annotation line is lost."""
    raw = 'void f(String a) {\n  // build the query\n  @SuppressWarnings("x")\n  q = "SELECT " + a; // NOSONAR\n  run(q);\n}'
    new = 'void f(String a) {\n    q = "SELECT " + a;\n    run(q);\n}'
    df = pd.DataFrame([{'sample_id': 'm1', 'code_raw': raw, 'source_code': new, 'orig_lines': [1, 4, 5, 6]}])
    found = {'m1': [[2, 'CWE-89'], [3, 'CWE-89'], [4, 'CWE-89'], [5, 'CWE-89']], 'gone': [[1, 'CWE-22']]}
    moved, st = context.move_findings(found, df)
    assert moved == {'m1': [[2, 'CWE-89'], [3, 'CWE-89']]}
    assert st == {'moved': 2, 'lost': 2, 'lost_by_line': {'comment': 1, 'annotation': 1}, 'methods_not_in_data': 1,
                  'findings_not_in_data': 1, 'line_text_changed': 1, 'flagged_methods': 1}


def test_random_split_report():
    """class_table and pairs_across on a made-up split column; unpaired puts two run sets side by side."""
    from seniordev_sec.preprocessing import class_table, pairs_across
    from seniordev_sec.eval.report import unpaired
    df, _ = get_splits()
    t = class_table(df, 'split')
    assert {k: [sum(v), sum(v[1:])] for k, v in t.items()} == {sp: [int((df.split == sp).sum()), int(((df.split == sp) & (df.y != 'SECURE')).sum())]
                                                         for sp in ('train', 'val', 'test')}
    assert pairs_across(df, 'split') == 0
    d = df.copy()
    d['rnd'] = d.split
    d.loc[d.sample_id == 'f0', 'rnd'] = 'train'                 # v0 is in test: its fixed version moves to train
    assert pairs_across(d, 'rnd') == 1 and pairs_across(d, 'rnd', 'train', 'val') == 0
    a = [{'roc_auc': x, 'pr_auc': x, 'binary_f1': x, 'binary_precision': x, 'binary_recall': x, 'pair_acc': x, 'strat_auc': x} for x in (.5, .6, .7)]
    T = unpaired(a, [{k: v + .1 for k, v in r.items()} for r in a], 'project', 'random')
    assert list(T.columns) == ['metric', 'project', 'random', 'difference'] and set(T.difference) == {'+0.100'}


def chunking_all(tok, splits, R):
    from seniordev_sec.data import chunking
    return chunking.build_all_chunks(tok, splits, R)


if __name__ == '__main__':
    tests = [f for n, f in list(globals().items()) if n.startswith('test_')]
    for f in tests:
        f()
        print('ok', f.__name__)
    print(f'all {len(tests)} checks passed')
