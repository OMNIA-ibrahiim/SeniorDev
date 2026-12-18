"""The context = text put before a method's code, as token ids (at most ctx_budget tokens).
Each arm is one {sample_id: ids} dict, so a new stage only adds a function here."""
import hashlib
import json
from pathlib import Path

import pandas as pd

CWE_NAME = {'CWE-89': 'SQL injection', 'CWE-79': 'cross-site scripting',
            'CWE-78': 'OS command injection', 'CWE-22': 'path traversal'}
MAX_FINDINGS, NO_FINDING = 2, 'semgrep: no finding'


def _ids(tok, text):
    return tok(text, add_special_tokens=False)['input_ids']


def control_context(tok, sample_ids):
    """The baseline arm: every method gets the same constant text."""
    ids = _ids(tok, NO_FINDING)
    return {s: ids for s in sample_ids}


# stage 1: Semgrep
def findings_from_scan(path, sample_ids):
    """Reads the stage-1 findings.jsonl -> {sample_id: [[line in the method, CWE], ...]}."""
    found = pd.read_json(path, lines=True, dtype={'sample_id': str})
    found = found[found.sample_id.isin(sample_ids)]
    return {sid: [list(pair) for pair in sorted({(int(line), cwe) for line, cwe in zip(group.line, group.cwe)})]
            for sid, group in found.groupby('sample_id')}


def load_findings(path, sample_ids=None):
    """Same dict, from the Kaggle bundle. With sample_ids=None nothing is checked (move_findings reports missing methods)."""
    with open(path, encoding='utf-8') as fh:
        found = json.load(fh)
    if sample_ids is not None:
        assert set(found) <= set(sample_ids), 'findings do not match this dataset'
    return found


def _line_kind(text):
    stripped = text.strip()
    return ('comment' if stripped.startswith(('//', '/*', '*'))
            else 'annotation' if stripped.startswith('@')
            else 'blank' if not stripped
            else 'other')


def move_findings(found, df):
    """Moves findings from the clean-code lines to the v2 lines with orig_lines. Returns (findings, stats).
    A finding on a line that v2 removed (comment, annotation, blank) is lost."""
    rows = df.set_index('sample_id')
    out, stats = {}, {'moved': 0, 'lost': 0, 'lost_by_line': {}, 'methods_not_in_data': 0, 'findings_not_in_data': 0,
                   'line_text_changed': 0}
    for sid, method_findings in found.items():
        if sid not in rows.index:
            stats['methods_not_in_data'] += 1
            stats['findings_not_in_data'] += len(method_findings)
            continue
        row = rows.loc[sid]
        pos = {int(old_line): index + 1 for index, old_line in enumerate(row.orig_lines)}
        raw = str(row.code_raw).replace('\r\n', '\n').replace('\r', '\n').split('\n')
        new = str(row.source_code).split('\n')
        moved = []
        for line, cwe in method_findings:
            line = int(line)
            if line in pos:
                moved.append([pos[line], cwe])
                stats['moved'] += 1
                stats['line_text_changed'] += ' '.join(raw[line - 1].split()) != ' '.join(new[pos[line] - 1].split())
            else:
                kind = _line_kind(raw[line - 1]) if 0 < line <= len(raw) else 'outside the method'
                stats['lost'] += 1
                stats['lost_by_line'][kind] = stats['lost_by_line'].get(kind, 0) + 1
        if moved:
            out[sid] = moved
    stats['flagged_methods'] = len(out)
    return out, stats


def semgrep_ids(tok, code, findings, budget):
    """`semgrep: CWE-89 SQL injection at: <flagged line> ; ...`; every finding gets an equal share of the budget."""
    lines = code.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    parts, seen = [], set()
    for ln, cwe in findings:
        snip = ' '.join(lines[ln - 1].split()) if 0 < ln <= len(lines) else ''
        if (cwe, snip) not in seen:
            seen.add((cwe, snip))
            parts.append((cwe, snip))
    parts = parts[:MAX_FINDINGS]
    room, ids = budget // len(parts), []
    for i, (cwe, snip) in enumerate(parts):
        ids += _ids(tok, ('semgrep: ' if i == 0 else ' ; ') + f'{cwe} {CWE_NAME[cwe]} at: {snip}')[:room]
    return ids


def semgrep_context(tok, df, findings, recipe):
    none = _ids(tok, NO_FINDING)
    return {sid: semgrep_ids(tok, str(code), findings[sid], recipe.ctx_budget) if sid in findings else none
            for sid, code in zip(df.sample_id, df.source_code)}


def rules_sha256(path):
    """sha256 of a rule file or folder -> (number of files, hex)."""
    root = Path(path)
    if root.is_file():
        return 1, hashlib.sha256(root.read_bytes()).hexdigest()
    digest, n_files = hashlib.sha256(), 0
    for file in sorted(item for item in root.rglob('*') if item.is_file()):
        digest.update(file.relative_to(root).as_posix().encode() + b'\0'
                      + hashlib.sha256(file.read_bytes()).hexdigest().encode() + b'\n')
        n_files += 1
    return n_files, digest.hexdigest()


def context_format(recipe):
    """The exact text of the context, for the model card."""
    return {'no_finding': NO_FINDING,
            'finding': 'semgrep: {cwe} {name} at: {flagged line, whitespace collapsed}',
            'separator': ' ; ',
            'max_findings': MAX_FINDINGS,
            'tokens_per_finding': f'{recipe.ctx_budget} // number of findings',
            'unique_by': '(CWE, line text)',
            'cwe_names': CWE_NAME,
            'budget_tokens': recipe.ctx_budget}


def check_context(ctx, df, recipe):
    """Every method has a context and none is longer than the budget."""
    assert set(df.sample_id) <= set(ctx), 'some methods have no context'
    assert max(len(v) for v in ctx.values()) <= recipe.ctx_budget, 'a context is longer than the budget'
