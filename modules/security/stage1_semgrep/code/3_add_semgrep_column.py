"""Add what Semgrep said about every method as columns. Input: final_dataset_clean.jsonl (not changed).

semgrep_found  1 = Semgrep flagged the method, 0 = it did not
semgrep_cwe    the type(s) it reported, e.g. CWE-89
semgrep_text   the text the model sees before the code (the notebook cuts it to 64 tokens)

Writes stage1_semgrep/results/final_dataset_semgrep.jsonl (all methods) and semgrep_flagged.csv (flagged only, opens in Excel).
"""
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]; OUT = ROOT / 'stage1_semgrep' / 'results'
NAME = {'CWE-89': 'SQL injection', 'CWE-79': 'cross-site scripting', 'CWE-78': 'OS command injection', 'CWE-22': 'path traversal'}
d = pd.read_json(ROOT / 'final_dataset_clean.jsonl', lines=True, dtype={'sample_id': str})
F = pd.read_json(OUT / 'findings.jsonl', lines=True, dtype={'sample_id': str}); F = F[F.sample_id.isin(d.sample_id)]
found = {s: sorted({(int(l), c) for l, c in zip(g.line, g.cwe)}) for s, g in F.groupby('sample_id')}


def text(sid, code):
    if sid not in found:
        return 'semgrep: no finding'
    lines, parts = code.replace('\r\n', '\n').replace('\r', '\n').split('\n'), []
    for ln, cwe in found[sid]:
        p = f'{cwe} {NAME[cwe]} at: ' + (' '.join(lines[ln - 1].split()) if 0 < ln <= len(lines) else '')
        if p not in parts:
            parts.append(p)
    return 'semgrep: ' + ' ; '.join(parts[:2])


d['semgrep_found'] = d.sample_id.isin(found).astype(int)
d['semgrep_cwe'] = [', '.join(sorted({c for _, c in found.get(s, [])})) for s in d.sample_id]
d['semgrep_text'] = [text(s, str(c)) for s, c in zip(d.sample_id, d.code)]
d.to_json(OUT / 'final_dataset_semgrep.jsonl', orient='records', lines=True)
v = d[d.semgrep_found == 1].rename(columns={'cls': 'real_label'})
v[['sample_id', 'split', 'project', 'method_name', 'real_label', 'semgrep_cwe', 'semgrep_text', 'code']].to_csv(OUT / 'semgrep_flagged.csv', index=False, encoding='utf-8-sig')
print('methods', len(d), '| flagged', len(v)); print(pd.crosstab(d.is_vulnerable, d.semgrep_found))
