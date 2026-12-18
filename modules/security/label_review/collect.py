"""Collect what is needed to review the labels of the 180 vulnerable methods of the v2 TEST split. READ ONLY for the data.

    python label_review/collect.py                      (test: first run ~10 min: NVD + GitHub; later runs use label_review/cache/)
    python label_review/collect.py --splits train,val   (-> label_review/train_val/review_input.jsonl; ~1 hour the first time)

Per method: the CVE description and CWE from NVD, the CWE of our data, the fix commit's patch from GitHub (hunks inside the
method, plus the list of every file the commit changed), and the diff with the fixed version of our data when there is a pair.
Never reads any model output (no npz, no predictions): the review must not be biased by them.
Output: label_review/review_input.jsonl.
"""
import argparse
import difflib
import json
import re
import time
from pathlib import Path

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'label_review'
CACHE = HERE / 'cache'
UA = {'User-Agent': 'label-review-script'}


def get(url, path, wait):
    """Cached GET. Returns text, or None when the server says not found."""
    if path.exists():
        t = path.read_text(encoding='utf-8')
        return None if t == '<NOT FOUND>' else t
    for attempt in range(5):
        r = requests.get(url, headers=UA, timeout=120)
        time.sleep(wait)
        if r.status_code == 200:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(r.text, encoding='utf-8')
            return r.text
        if r.status_code == 404 or (r.status_code == 403 and 'cannot be rendered' in r.text):   # 403: patch holds PDF bytes
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('<NOT FOUND>', encoding='utf-8')
            return None
        print(f'   {r.status_code} on {url}, retry {attempt + 1}', flush=True)
        time.sleep(30)
    raise RuntimeError(f'could not fetch {url}')


def nvd(cve):
    t = get(f'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}', CACHE / 'nvd' / f'{cve}.json', 6.5)
    vs = json.loads(t).get('vulnerabilities') if t else None
    v = vs[0]['cve'] if vs else None                # an empty list = the CVE id is not in NVD
    if not v:
        return {'desc': None, 'cwe_nvd': []}
    desc = next((x['value'] for x in v.get('descriptions', []) if x['lang'] == 'en'), None)
    cwes = sorted({d['value'] for w in v.get('weaknesses', []) for d in w['description']})
    return {'desc': desc, 'cwe_nvd': cwes}


def patch(repo, sha):
    return get(f'https://github.com/{repo}/commit/{sha}.patch', CACHE / 'commits' / f'{repo.replace("/", "__")}__{sha}.patch', 1.0)


HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$')


def parse_patch(text):
    """-> (subject, {file path (old side): [hunk dicts]}, [(path, added, removed)])"""
    subject = ''
    m = re.search(r'^Subject: (.*(?:\n [^\n]*)*)', text, re.M)
    if m:
        subject = re.sub(r'\s+', ' ', m.group(1)).replace('[PATCH] ', '').strip()
    files, stats, cur, h = {}, [], None, None
    for line in text.split('\n'):
        if line.startswith('diff --git '):
            m2 = re.match(r'diff --git a/(.*) b/(.*)$', line)
            old, cur = (m2.group(1), m2.group(2)) if m2 else (line, line)
            files[cur] = []
            if old != cur:                       # renamed or moved: the method's path is the old one
                files[old] = files[cur]
            stats.append([cur if old == cur else f'{old} -> {cur}', 0, 0])
            h = None
        elif cur is not None and (mm := HUNK.match(line)):
            h = {'old_start': int(mm.group(1)), 'old_len': int(mm.group(2) or 1), 'new_len': int(mm.group(4) or 1),
                 'head': mm.group(5).strip(), 'lines': [line]}
            files[cur].append(h)
        elif h is not None and line[:1] in ('+', '-', ' ', '\\') and not line.startswith(('+++', '---')):
            h['lines'].append(line)
            if line.startswith('+'):
                stats[-1][1] += 1
            elif line.startswith('-'):
                stats[-1][2] += 1
    return subject, files, [tuple(s) for s in stats]


def norm(s):
    return ' '.join(s.split())


def _share(h, code):
    rem = [norm(x[1:]) for x in h['lines'][1:] if x[:1] == '-' and len(norm(x[1:])) > 3]
    return (sum(c in code for c in rem) / len(rem)) if rem else None


def method_hunks(files, r):
    """Hunks of the method's file that touch the method. A hunk is kept when most of its removed lines are lines of the
    method (or it only adds lines inside the method's line range). Whole-file deletions are reported as such."""
    fp = str(r.file_path).replace('\\', '/')
    cand = [p for p in files if p == fp or p.endswith('/' + fp) or fp.endswith('/' + p)]
    if not cand:
        name = fp.split('/')[-1]
        cand = [p for p in files if p.split('/')[-1] == name]
    if not cand:
        return [], 'file not in the commit'
    hunks = [h for p in cand for h in files[p]]
    if len(hunks) == 1 and hunks[0]['new_len'] == 0 and hunks[0]['old_start'] <= 1:
        return [], f"whole file deleted by the fix commit ({hunks[0]['old_len']} lines)"
    code = {norm(x) for x in str(r.code_raw).split('\n') if len(norm(x)) > 3}
    if pd.notna(r.start_line) and pd.notna(r.end_line):
        a, b = int(r.start_line), int(r.end_line)
        near = [h for h in hunks if h['old_start'] <= b and h['old_start'] + h['old_len'] - 1 >= a]
        hit = [h for h in near if (_share(h, code) or 0) >= 0.5 or (_share(h, code) is None and h['old_start'] > a)]
        if hit:
            return hit, 'lines'
    hit = []
    for h in hunks:
        changed = [norm(x[1:]) for x in h['lines'][1:] if x[:1] == '-' and len(norm(x[1:])) > 3]
        ctx = [norm(x[1:]) for x in h['lines'][1:] if x[:1] == ' ' and len(norm(x[1:])) > 3]
        if (changed and sum(c in code for c in changed) >= max(1, len(changed) // 2)) or \
           (not changed and sum(c in code for c in ctx) >= 3) or str(r.method_name) in h['head']:
            hit.append(h)
    return hit, ('code lines' if hit else 'no hunk found in the file')


def full_repo(d):
    """project names without an owner (MegaVul: 'gocd') -> the owner/name used by the other rows."""
    full = sorted({p for p in d.project.dropna().unique() if '/' in p})
    return lambda p: p if '/' in p else next((f for f in full if f.split('/')[-1] == p), f'{p}/{p}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--splits', default='test')
    splits = ap.parse_args().splits.split(',')
    d = pd.read_json(ROOT / 'final_dataset_v2.jsonl', lines=True, dtype={'sample_id': str})
    t = d[d.split.isin(splits) & (d.cls != 'SECURE')].copy()
    expected = {'test': 180, 'train': 1284, 'val': 161}
    assert len(t) == sum(expected[s] for s in splits), len(t)
    fixed = d[d.secure_kind == 'patched'].dropna(subset=['pair_id']).drop_duplicates('pair_id').set_index('pair_id')
    repo_of = full_repo(d)
    cves = {c: nvd(c) for c in sorted(t.cve_id.unique())}
    print(f'NVD: {len(cves)} CVEs, without description: {[c for c, v in cves.items() if not v["desc"]]}', flush=True)
    patches = {}
    for repo, sha in sorted({(repo_of(p), s) for p, s in zip(t.project, t.commit_sha)}):
        txt = patch(repo, sha)
        patches[repo, sha] = parse_patch(txt) if txt else None
    print(f'GitHub: {len(patches)} commits, not found: {[f"{r}@{s[:8]}" for (r, s), v in patches.items() if v is None]}', flush=True)
    rows = []
    for r in t.itertuples():
        repo = repo_of(r.project)
        p = patches[repo, r.commit_sha]
        if p is None:
            hunks, how, subject, stats = [], 'commit not found on GitHub', '', []
        else:
            subject, files, stats = p
            hunks, how = method_hunks(files, r)
        pair_diff = None
        if pd.notna(r.pair_id) and r.pair_id in fixed.index:
            f = fixed.loc[r.pair_id]
            pair_diff = '\n'.join(difflib.unified_diff(str(r.code_raw).split('\n'), str(f.code_raw).split('\n'),
                                                       'vulnerable', 'fixed', n=2, lineterm=''))
        rows.append({'sample_id': r.sample_id, 'split': r.split, 'source': r.source, 'repo': repo, 'commit': r.commit_sha, 'cve_id': r.cve_id,
                     'cve_description': cves[r.cve_id]['desc'], 'cwe_nvd': cves[r.cve_id]['cwe_nvd'], 'cwe_label': r.cls,
                     'cwe_source': [f'CWE-{x}' for x in (r.orig_cwe or [])], 'file_path': r.file_path, 'method_name': r.method_name,
                     'start_line': None if pd.isna(r.start_line) else int(r.start_line), 'code_raw': r.code_raw,
                     'vulnerable_lines_raw': list(r.vulnerable_lines_raw or []), 'commit_subject': subject,
                     'commit_files': [{'path': a, 'added': b, 'removed': c} for a, b, c in stats],
                     'method_diff': '\n'.join('\n'.join(h['lines']) for h in hunks), 'method_diff_found_by': how,
                     'pair_diff': pair_diff})
    out = HERE / 'review_input.jsonl' if splits == ['test'] else HERE / '_'.join(splits) / 'review_input.jsonl'
    out.parent.mkdir(exist_ok=True)
    pd.DataFrame(rows).to_json(out, orient='records', lines=True, force_ascii=False)
    R = pd.DataFrame(rows)
    print(f'wrote {out}: {len(R)} methods')
    print('method diff found by:', R.method_diff_found_by.value_counts().to_dict())
    print('with a pair diff:', int(R.pair_diff.notna().sum()), '| with neither:', int(((R.method_diff == '') & R.pair_diff.isna()).sum()))


if __name__ == '__main__':
    main()
