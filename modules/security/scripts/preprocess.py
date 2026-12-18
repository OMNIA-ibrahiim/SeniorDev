"""Build final_dataset_v2.jsonl and check it (docs/PREPROCESSING.md).
It first proves the code rebuilds the stage-1 data exactly, then checks that v2 only changed the code format."""
import argparse
import hashlib
import os
import re
import sys
from pathlib import Path

os.environ.setdefault('HF_HUB_OFFLINE', '1')
import torch  # noqa: F401,E402  (import before pandas, or Windows fails to load torch)
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from seniordev_sec import config, preprocessing as pp  # noqa: E402

RAW, CLEAN, V2 = ROOT / 'final_dataset.jsonl', ROOT / 'final_dataset_clean.jsonl', ROOT / 'final_dataset_v2.jsonl'
FIELDS_KEPT = ['sample_id', 'source', 'is_vulnerable', 'cls', 'orig_cwe', 'cve_id', 'pair_id', 'project', 'commit_sha', 'file_path',
               'method_name', 'start_line', 'end_line', 'version', 'secure_kind', 'split', 'split_random']


def sha(b):
    return hashlib.sha256(b).hexdigest()


def same(a, b):
    """Equal values, with None == NaN."""
    def eq(x, y):
        if isinstance(x, list) or isinstance(y, list):
            return x == y
        return (pd.isna(x) and pd.isna(y)) or x == y
    return all(eq(x, y) for x, y in zip(a, b))


def inside(new_line, old_line):
    """True if only spaces and comments were taken out of old_line."""
    it = iter(re.sub(r'\s', '', old_line))
    return all(ch in it for ch in re.sub(r'\s', '', new_line))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--skip-proof', action='store_true', help='do not rebuild the clean data first')
    args = ap.parse_args()
    from transformers import AutoTokenizer
    recipe = config.Recipe()
    tok = AutoTokenizer.from_pretrained(recipe.model_name)
    raw = pd.read_json(RAW, lines=True, dtype={'sample_id': str})
    fails = []

    if not args.skip_proof:
        print('=' * 100 + '\nPROOF: steps 1, 4, 5, 6 give today\'s data exactly\n' + '=' * 100)
        clean = pp.build_dataset(raw, 'clean')
        got, want = sha(clean.to_json(orient='records', lines=True).encode()), sha(CLEAN.read_bytes())
        print(f'    sha256 of step 1 output   {got[:16]}\n'
              f'    sha256 of {CLEAN.name} {want[:16]}  -> {"SAME" if got == want else "DIFFERENT"}')
        if got != want:
            fails.append('step 1 differs from final_dataset_clean.jsonl')
        ref = config.DATASETS['clean']
        fp = pp.report_training_steps(CLEAN, tok, recipe, ref['counts'])
        ok = fp == ref['chunks']
        print(f'    chunks {fp}\n    expected {ref["chunks"]}  -> {"SAME" if ok else "DIFFERENT"}')
        if not ok:
            fails.append('chunks differ from stage 1')

    print('\n' + '=' * 100 + '\nBUILD final_dataset_v2.jsonl\n' + '=' * 100)
    v2 = pp.build_dataset(raw, 'v2')
    assert V2.name not in (RAW.name, CLEAN.name)
    v2.to_json(V2, orient='records', lines=True)
    print(f'    written {V2.name}: {len(v2)} methods, sha256 {sha(V2.read_bytes())[:16]}')

    print('\n' + '=' * 100 + '\nCHECKS on v2\n' + '=' * 100)
    clean = pd.read_json(CLEAN, lines=True, dtype={'sample_id': str})
    back = pd.read_json(V2, lines=True, dtype={'sample_id': str})
    for sp in ('val', 'test'):
        a_, b_ = clean[clean.split == sp].sample_id.tolist(), back[back.split == sp].sample_id.tolist()
        print(f'    {sp}: same sample_ids in the same order: {a_ == b_} ({len(a_)} -> {len(b_)})')
        if a_ != b_:
            fails.append(f'{sp} methods changed')
    c = clean.set_index('sample_id').loc[back.sample_id]
    bad = [f for f in FIELDS_KEPT[1:] if not same(c[f].tolist(), back[f].tolist())]
    print(f'    fields other than code / vulnerable_lines that changed: {bad or "none"}')
    if bad:
        fails.append(f'fields changed: {bad}')
    print(f'    code_raw = the code of final_dataset_clean.jsonl: {c.code.tolist() == back.code_raw.tolist()}')
    toks = [(s, pp.code_tokens(r, drop_annotations=True), pp.code_tokens(n))
            for s, r, n in zip(back.sample_id, back.code_raw, back.code)]
    ws = [s for s, x, y in toks if x != y]
    tok_diff = [s for s, x, y in toks if [''.join(t.split()) for t in x] != [''.join(t.split()) for t in y]]
    print(f'    methods whose Java tokens changed beyond spaces (after the listed annotations are left out): '
          f'{len(tok_diff)} {tok_diff[:5]}')
    left = sum(any(pp.is_no_security_annotation(n) for n in pp._walk(pp.parse(c)[0].root_node)) for c in back.code)
    print(f'    listed annotations still in the v2 code: {left}')
    if left:
        fails.append('listed annotations left')
    print(f'    methods where only the spaces INSIDE one token changed (Java text blocks, unparsable code): '
          f'{len(ws) - len(tok_diff)} {ws[:5]}')
    if tok_diff:
        fails.append(f'{len(tok_diff)} methods changed more than their format')
    moved = [s for s, v, o, vr in zip(back.sample_id, back.vulnerable_lines, back.orig_lines, back.vulnerable_lines_raw)
             if any(o[x - 1] not in set(vr) for x in v)]
    text = [s for s, v, o, n, r in zip(back.sample_id, back.vulnerable_lines, back.orig_lines, back.code, back.code_raw)
            if any(not inside(n.split('\n')[x - 1], r.split('\n')[o[x - 1] - 1]) for x in v)]
    print(f'    vulnerable lines that point to another original line: {len(moved)} '
          f'| whose text is not from that line: {len(text)}')
    if moved or text:
        fails.append('vulnerable lines moved wrongly')

    print('\n' + '=' * 100 + '\nSTEPS 4-6 on v2 (as the training code runs them)\n' + '=' * 100)
    expected = pp.counts(back)
    fp = pp.report_training_steps(V2, tok, recipe, expected)
    print(f'    v2 counts {{split: [methods, vulnerable]}}: {expected}\n    v2 chunks: {fp}')
    want = config.DATASETS['v2']
    same_cfg = expected == want['counts'] and fp == want['chunks']
    print(f'    = config.DATASETS["v2"]: {same_cfg}')
    if not same_cfg:
        fails.append('v2 differs from config.DATASETS["v2"]: update config.py (and rule 6) only if the change is agreed')

    print('\n' + ('ALL CHECKS PASSED' if not fails else 'FAILED: ' + '; '.join(fails)))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
