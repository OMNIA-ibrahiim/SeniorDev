"""Split long methods into overlapping token windows. At prediction the most vulnerable chunk decides for the method."""
import hashlib

import numpy as np

from ..config import L2I


def vuln_rel_lines(r):
    lines = [int(line) for line in (r.vulnerable_lines or []) if str(line).lstrip('-').isdigit()]
    n_lines = str(r.source_code).count('\n') + 1
    rel = ([line - int(r.start_line) for line in lines] if lines and min(lines) >= int(r.start_line)
           else [line - 1 for line in lines])
    return [line for line in rel if 0 <= line < n_lines]


def chunk_method(tok, code, rel_lines, win, stride):
    """List of (token_ids, contains_a_vulnerable_line)."""
    enc = tok(code, add_special_tokens=False, return_offsets_mapping=True)
    ids = enc['input_ids']
    offsets = [span[0] for span in enc['offset_mapping']]
    line_start_char = np.cumsum([0] + [len(line) + 1 for line in code.split('\n')[:-1]])
    vuln_tokens = set(int(np.searchsorted(offsets, line_start_char[line_no])) for line_no in rel_lines)
    starts = list(range(0, max(1, len(ids) - win) + 1, stride))
    if starts[-1] + win < len(ids):
        starts.append(len(ids) - win)
    return [(ids[start:start + win], any(start <= token < start + win for token in vuln_tokens)) for start in starts]


def build_chunks(tok, df, training, recipe):
    """Rows of (sample_id, ids, label, weight). In training a vulnerable method keeps only the chunks with its
    vulnerable lines, so the label is not put on clean code."""
    rows = []
    for row in df.itertuples():
        chunks = chunk_method(tok, str(row.source_code), vuln_rel_lines(row) if row.y != 'SECURE' else [],
                              recipe.window, recipe.stride)
        if training and row.y != 'SECURE':
            hit = [chunk for chunk in chunks if chunk[1]]
            chunks = hit if hit else chunks[:1]
        elif training:
            chunks = chunks[:recipe.max_secure_chunks]
        for ids, _ in chunks:
            rows.append((row.sample_id, ids, L2I[row.y], float(row.w)))
    return rows


def build_all_chunks(tok, splits, recipe):
    """Chunks of (train, val, test), shared by every arm."""
    return [build_chunks(tok, split_df, index == 0, recipe) for index, split_df in enumerate(splits)]


def fingerprint(chunks):
    """Number of chunks + short hash per split: it changes if the tokenizer or the data change."""
    out = {}
    for name, rows in zip(('train', 'val', 'test'), chunks):
        digest = hashlib.sha256()
        for sid, ids, label, _ in rows:
            digest.update(f'{sid}|{",".join(map(str, ids))}|{label}\n'.encode())
        out[name] = [len(rows), digest.hexdigest()[:16]]
    return out
