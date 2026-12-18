"""The 20 methods the user judges herself, with NO judgment of Claude and no model output in the files.

    python label_review/make_your_20.py

Sample: the 180 test vulnerable methods in a random order (seed 0); walk it and keep a method unless its CVE already has 2,
until 20 (so one big commit cannot fill the sample).
Output: label_review/for_you_20.md (to read) and label_review/for_you_20_answers.csv (to fill: verdict, cwe_ok, note).
"""
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
N, PER_CVE, SEED = 20, 2, 0
MAX_DIFF_LINES = 160
CHOICES = """- **real_fix**: the change fixes the vulnerability itself (e.g. PreparedStatement, escaping, a path check)
- **real_elsewhere**: the change is related (e.g. input validation), but the dangerous line is in another method
- **unrelated**: the change has nothing to do with the vulnerability (rename, formatting, logging, refactoring) = label noise
- **unclear**"""


def sample(R):
    order = np.random.default_rng(SEED).permutation(len(R))
    keep, per = [], {}
    for i in order:
        c = R.cve_id.iloc[i]
        if per.get(c, 0) < PER_CVE:
            keep.append(i)
            per[c] = per.get(c, 0) + 1
        if len(keep) == N:
            break
    return R.iloc[keep].reset_index(drop=True)


def cut(text, n=MAX_DIFF_LINES):
    lines = text.split('\n')
    return text if len(lines) <= n else '\n'.join(lines[:n]) + f'\n... ({len(lines) - n} more lines)'


def case(k, r):
    vl = set(r.vulnerable_lines_raw or [])
    code = '\n'.join(f"{'>>' if i in vl else '  '} {i:3} {l}" for i, l in enumerate(str(r.code_raw).split('\n'), 1))
    files = r.commit_files or []
    java = [f for f in files if f['path'].endswith('.java')]
    flist = '\n'.join(f"  - `{f['path']}` (+{f['added']} / -{f['removed']})" for f in files[:25])
    if len(files) > 25:
        flist += f'\n  - ... {len(files) - 25} more files'
    if r.method_diff:
        diff, src = cut(r.method_diff), 'the fix commit on GitHub, hunks inside this method'
    elif r.pair_diff:
        diff, src = cut(r.pair_diff), 'this method vs its fixed version in our data (the commit patch had no hunk for it)'
    else:
        diff, src = None, f'none ({r.method_diff_found_by}; no fixed version in our data)'
    out = [f'## Case {k}: `{r.sample_id}`', '',
           f'- **CVE:** {r.cve_id} | **label in our data:** {r.cwe_label} (source CWE {", ".join(r.cwe_source) or "-"}) | '
           f'**NVD CWE:** {", ".join(r.cwe_nvd) or "-"}',
           f'- **CVE description (NVD):** {r.cve_description or "(not found in NVD)"}',
           f'- **project:** {r.repo} | **file:** `{r.file_path}` | **method:** `{r.method_name}` | **source:** {r.source}',
           f'- **fix commit:** {r.commit[:12]} "{r.commit_subject or "-"}" - {len(files)} files changed ({len(java)} .java):', flist, '',
           f'**The method before the fix** (`>>` = lines the dataset marks as changed by the fix):', '```java', code, '```', '',
           f'**Diff** ({src}):']
    out += ['```diff', diff, '```'] if diff else ['_No diff available._']
    out += ['', f'**Your answer (case {k}):** verdict = ______ | CWE right? yes / no / unclear | note: ______', '', '---', '']
    return '\n'.join(out)


def main():
    R = pd.read_json(HERE / 'review_input.jsonl', lines=True, dtype={'sample_id': str})
    S = sample(R)
    head = ['# Your 20 methods: is the "vulnerable" label right?', '',
            f'{N} of the 180 vulnerable methods of the v2 test split, random (seed {SEED}), at most {PER_CVE} per CVE: '
            f'{S.cve_id.nunique()} CVEs, {S.repo.nunique()} projects, sources {S.source.value_counts().to_dict()}.', '',
            'For each case pick one verdict:', CHOICES, '',
            'and say whether the CWE of the label looks right. Write the answers in `for_you_20_answers.csv` '
            '(columns `verdict`, `cwe_ok`, `note`). Please do not open `claude_review.csv` before you finish.', '', '---', '']
    text = '\n'.join(head) + '\n'.join(case(k, r) for k, r in enumerate(S.itertuples(), 1))
    (HERE / 'for_you_20.md').write_text(text, encoding='utf-8')
    S.assign(case=range(1, N + 1), verdict='', cwe_ok='', note='')[['case', 'sample_id', 'cve_id', 'cwe_label', 'verdict', 'cwe_ok', 'note']] \
        .to_csv(HERE / 'for_you_20_answers.csv', index=False, encoding='utf-8-sig')
    print(f'wrote for_you_20.md and for_you_20_answers.csv: {len(S)} methods, {S.cve_id.nunique()} CVEs, '
          f'{S.repo.nunique()} projects, sources {S.source.value_counts().to_dict()}, labels {S.cwe_label.value_counts().to_dict()}')
    print('per CVE:', S.cve_id.value_counts().to_dict())


if __name__ == '__main__':
    main()
