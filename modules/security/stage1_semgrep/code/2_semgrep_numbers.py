"""Stage 1: coverage of Semgrep findings and Semgrep-alone scores. Reads the output of 1_run_semgrep.py.

A method is flagged when it has at least one finding mapped to our 4 CWEs (any of them).
Per-CWE scores are one-vs-rest: predicted positive for a CWE when a finding has that CWE.

python stage1_semgrep/code/2_semgrep_numbers.py --findings stage1_semgrep/results [--split-csv file with sample_id,split]
"""
import argparse
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
CWES = ['CWE-89', 'CWE-79', 'CWE-78', 'CWE-22']
ap = argparse.ArgumentParser()
ap.add_argument('--data', default=str(ROOT / 'final_dataset_clean.jsonl'))
ap.add_argument('--findings', default=str(ROOT / 'stage1_semgrep' / 'results'))
ap.add_argument('--split-csv', help='use this split instead of the one inside the data file')
a = ap.parse_args()

df = pd.read_json(a.data, lines=True, dtype={'sample_id': str})
if a.split_csv:
    df['split'] = df.sample_id.map(pd.read_csv(a.split_csv, dtype=str).set_index('sample_id')['split'])
    assert df.split.notna().all()
F = pd.read_json(Path(a.findings) / 'findings.jsonl', lines=True, dtype={'sample_id': str})
F = F[F.sample_id.isin(df.sample_id)].reset_index(drop=True)       # the scan covered all 13,448 methods; keep the cleaned ones
is_custom = [s == 'custom' or any(r.startswith('seniordev-') for r in m) for s, m in zip(F.rule_source, F.also_matched_by)]


def prf(t, p):
    tp, fp, fn, tn = (t & p).sum(), (~t & p).sum(), (t & ~p).sum(), (~t & ~p).sum()
    pr, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    return {'TP': int(tp), 'FP': int(fp), 'FN': int(fn), 'precision': pr, 'recall': rc,
            'F1': 2 * tp / max(2 * tp + fp + fn, 1), 'FPR': fp / max(fp + tn, 1)}


def share(mask):
    return f'{mask.mean():6.1%} ({int(mask.sum())}/{len(mask)})'


vul = df.cls != 'SECURE'
out = {}
for name, f in [('custom + community (default)', F), ('custom only', F[is_custom])]:
    types = f.groupby('sample_id').cwe.agg(set)
    df['types'] = [types.get(s, set()) for s in df.sample_id]
    hit = df.types.map(len) > 0
    right = pd.Series([c in t for c, t in zip(df.cls, df.types)], index=df.index)
    on_line = {(s, l) for s, ln, en in zip(f.sample_id, f.line, f.end_line) for l in range(ln, en + 1)}
    line_hit = pd.Series([any((s, l) in on_line for l in (v or [])) for s, v in zip(df.sample_id, df.vulnerable_lines)], index=df.index)
    print(f'\n################ {name}: {len(f)} findings on {int(hit.sum())} methods')
    print('COVERAGE (whole dataset)')
    print('  vulnerable            ', share(hit[vul]), '| with the right CWE', share(right[vul]), '| on a vulnerable line', share(line_hit[vul]))
    print('  secure                ', share(hit[~vul]))
    for k, g in df[~vul].groupby('secure_kind'):
        print(f'     {k:19s}', share(hit[g.index]))
    for c in CWES:
        m = df.cls == c
        print(f'  vulnerable {c}     ', share(hit[m]), '| right CWE', share(right[m]))
    for s, g in df.groupby('source'):
        print(f'  {s:13s} vulnerable', share(hit[g.index][vul[g.index]]), '| secure', share(hit[g.index][~vul[g.index]]),
              '| patched', share(hit[g.index][g.secure_kind == 'patched']))
    d = df.assign(hit=hit)[df.pair_id.notna()]
    v = d[d.cls != 'SECURE'].groupby('pair_id').hit.max(); p = d[d.secure_kind == 'patched'].groupby('pair_id').hit.max()
    j = pd.concat([v, p], axis=1, keys=['v', 'p']).dropna().astype(bool)
    print(f'  PAIRS ({len(j)}): flagged in both {(j.v & j.p).sum()} | only vulnerable {(j.v & ~j.p).sum()} '
          f'| only fixed {(~j.v & j.p).sum()} | neither {(~j.v & ~j.p).sum()}')
    res = {}
    for sp in ['train', 'val', 'test', 'ALL']:
        m = pd.Series(True, index=df.index) if sp == 'ALL' else df.split == sp
        r = {'binary': prf(vul[m], hit[m])}
        r.update({c: prf(df.cls[m] == c, df.types[m].map(lambda t: c in t)) for c in CWES})
        r['macro_F1_4cwe'] = sum(r[c]['F1'] for c in CWES) / 4
        r['flag_everything_F1'] = prf(vul[m], vul[m] | True)['F1']
        res[sp] = r
        print(f'\nSEMGREP ALONE on {sp} (n={int(m.sum())}, vulnerable={int(vul[m].sum())}) | macro-F1 over 4 CWEs '
              f"{r['macro_F1_4cwe']:.3f} | F1 of flagging everything {r['flag_everything_F1']:.3f}")
        if sp in ('test', 'ALL'):
            print(pd.DataFrame({k: r[k] for k in ['binary'] + CWES}).T.round(3).to_string())
        else:
            print('  ', {k: round(x, 3) for k, x in r['binary'].items()})
    out[name] = res
tag = '_' + Path(a.split_csv).stem if a.split_csv else ''
json.dump(out, open(Path(a.findings) / f'metrics{tag}.json', 'w'), indent=1)
print('\ntop rules:\n' + F.rule_id.value_counts().head(12).to_string())
