"""All data preparation steps (docs/PREPROCESSING.md), run by scripts/preprocess.py.
No step uses the label to decide what to change, val and test keep the same methods, and nothing is chosen on test."""
import re

import numpy as np
import pandas as pd

SPLITS = ('train', 'val', 'test')
_WRAP = 'class SeniorDevWrapper {\n'          # tree-sitter can't parse a method without a class around it
_PARSER = None
# removed in step 3. Other annotations stay, because some hold SQL strings (@SqlQuery).
NO_SECURITY_ANNOTATIONS = {'Override', 'Deprecated', 'SuppressWarnings', 'Nullable', 'NonNull', 'Nonnull', 'CheckForNull',
                           'VisibleForTesting'}


def counts(df, label='cls'):
    """{split: [methods, vulnerable]}"""
    return {sp: [int((df.split == sp).sum()), int(((df.split == sp) & (df[label] != 'SECURE')).sum())] for sp in SPLITS}


def show(step, before, after, label='cls'):
    before_counts, after_counts = counts(before, label), counts(after, label)
    print(f'{step}')
    for split in SPLITS:
        print(f'    {split:5s}  methods {before_counts[split][0]:6d} -> {after_counts[split][0]:6d}   '
              f'vulnerable {before_counts[split][1]:5d} -> {after_counts[split][1]:5d}')


# step 1: remove unit-test code. A fix commit also edits its tests, so the tests got wrong labels.
def is_test_code(d):
    """Test folders, *Test.java-style files, or @Test. Files under src/main are kept."""
    path = d.file_path.fillna('').str.replace('\\', '/', regex=False)
    main = path.str.contains(r'(?:^|/)src/main/')
    return (path.str.contains(r'(?:^|/)src/(?:test|it|androidTest|integrationTest|functionalTest|testFixtures)[^/]*/')
            | (path.str.contains(r'(?:^|/)(?:test|tests|javatests|unittest|unittests)/') & ~main)
            | (path.str.contains(r'(?:Test|Tests|TestCase|IT)\.java$') & ~main)
            | d.code.str.contains(r'@Test\b'))


def remove_test_code(d):
    return d[~is_test_code(d)]


# helpers: parse one method with tree-sitter
def _parser():
    global _PARSER
    if _PARSER is None:
        import tree_sitter as ts
        import tree_sitter_java as tsj
        _PARSER = ts.Parser(ts.Language(tsj.language()))
    return _PARSER


def _enc(s):
    return s.encode('utf-8', errors='surrogatepass')


def _dec(b):
    return b.decode('utf-8', errors='surrogatepass')


def parse(code):
    """(tree, source bytes, byte offset of the method inside the source)."""
    src = _enc(_WRAP + code + '\n}\n')
    return _parser().parse(src), src, len(_enc(_WRAP))


def _walk(node, skip=lambda n: False):
    """Every node, in order. The children of a node for which skip(n) is true are not visited."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        if not skip(n):
            stack.extend(reversed(n.children))


def is_no_security_annotation(n):
    """True for @Override, @javax.annotation.Nullable, ... (only the last part of the name is checked)."""
    if n.type not in ('marker_annotation', 'annotation'):
        return False
    name = n.child_by_field_name('name')
    return name is not None and _dec(name.text).split('.')[-1] in NO_SECURITY_ANNOTATIONS


def _removed(n):
    return n.type in ('line_comment', 'block_comment') or is_no_security_annotation(n)


def code_tokens(code, drop_annotations=False):
    """Java tokens without comments and whitespace. Used to prove that step 3 changes the format only."""
    tree, src, _ = parse(code)
    out = []
    gone = _removed if drop_annotations else (lambda n: n.type in ('line_comment', 'block_comment'))
    for n in _walk(tree.root_node, skip=gone):
        if gone(n):
            continue
        if n.child_count == 0 and n.end_byte > n.start_byte:
            out.append(_dec(src[n.start_byte:n.end_byte]))
    return out


# step 2: remove broken extractions (train only, so the benchmark stays the same).
# Some methods were cut wrongly and hold a file header or several methods.
def is_broken(code):
    """Starts with a header line, has 5+ parse errors, or is not exactly one method."""
    first = next((line.strip() for line in code.split('\n') if line.strip()), '')
    if re.match(r'(\*/|\*|package\s|import\s)', first):
        return True
    tree, _, _ = parse(code)
    root = tree.root_node
    errors = sum(1 for node in _walk(root) if node.type == 'ERROR' or node.is_missing)
    body = root.children[0].child_by_field_name('body') if root.children else None
    decl = [node for node in (body.children if body is not None else [])
            if node.type in ('method_declaration', 'constructor_declaration')]
    return errors >= 5 or len(decl) != 1


def remove_broken(d, splits=('train',)):
    broken = d.code.map(is_broken)
    print(f'    broken methods per split: {d[broken].split.value_counts().reindex(SPLITS, fill_value=0).to_dict()} '
          f'-> removed from {list(splits)} only')
    return d[~(broken & d.split.isin(splits))]


# step 3: normalise the code format (all splits).
# Each source has its own format and its own share of vulnerable methods, so the format leaked the label.
# Comments go too, because some of them give the answer (e.g. "prone to sql injection").
def _common_indent(lines):
    """The indentation shared by all lines."""
    prefix = None
    for line in lines:
        indent = re.match(r'[ \t]*', line).group(0)
        if prefix is None:
            prefix = indent
        else:
            k = 0
            while k < min(len(prefix), len(indent)) and prefix[k] == indent[k]:
                k += 1
            prefix = prefix[:k]
    return prefix or ''


def normalise_code(code, vulnerable_lines=()):
    """-> (code, vulnerable_lines, orig_lines, n comments, n annotations).
    orig_lines maps every new line back to its original line, so findings and labels can follow the code."""
    tree, src, start = parse(code)
    # keep the line breaks of removed parts for now, so the line numbers don't move yet
    end = len(src) - len(b'\n}\n')                    # skip the wrapper's closing brace
    cuts, n_com, n_ann = [], 0, 0
    for node in _walk(tree.root_node, skip=_removed):
        if not _removed(node):
            continue
        cut_end = node.end_byte
        if node.type.endswith('annotation'):
            n_ann += 1
            while cut_end < end and src[cut_end:cut_end + 1] in (b' ', b'\t'):
                cut_end += 1
        else:
            n_com += 1
        cuts.append((max(node.start_byte, start), min(cut_end, end)))
    body, pos, touched = [], start, set()
    for cut_start, cut_end in sorted(cuts):
        if cut_start < pos or cut_end <= cut_start:                         # already inside a cut
            continue
        body.append(src[pos:cut_start])
        body.append(b'\n' * src[cut_start:cut_end].count(b'\n'))
        pos = cut_end
        if b'\n' in src[cut_start:cut_end]:                         # indentation after a multi-line cut is meaningless
            touched.add(src[start:cut_end].count(b'\n') + 1)
    body.append(src[pos:end])
    text = _dec(b''.join(body))
    # one line-end style, no trailing spaces, no empty lines
    lines = []
    for line_no, line in enumerate(text.split('\n'), start=1):
        for part in line.split('\r'):
            if part.strip():
                lines.append((line_no, part.rstrip()))
    if not lines:
        return code, list(vulnerable_lines), list(range(1, code.count('\n') + 2)), n_com, n_ann
    # CVEfixes always indents the first line, so it starts at column 0 here
    first = lines[0][1].lstrip()
    rest = lines[1:]
    ref = [text_line for line_no, text_line in rest if line_no not in touched] or [text_line for _, text_line in rest]
    indent = _common_indent(ref) if rest else ''
    rest = [text_line[len(indent):] if text_line.startswith(indent) else text_line.lstrip() for _, text_line in rest]
    new = '\n'.join([first] + rest)
    orig = [line_no for line_no, _ in lines]
    vuln_set = {int(value) for value in vulnerable_lines if str(value).lstrip('-').isdigit()}
    new_vl = [new_index + 1 for new_index, old_line in enumerate(orig) if old_line in vuln_set]
    return new, new_vl, orig, n_com, n_ann


def normalise(d):
    out = d.copy()
    res = [normalise_code(str(code), v) for code, v in zip(d.code, d.vulnerable_lines)]
    out['code_raw'] = d.code
    out['vulnerable_lines_raw'] = d.vulnerable_lines
    out['code'] = [item[0] for item in res]
    out['vulnerable_lines'] = [item[1] for item in res]
    out['orig_lines'] = [item[2] for item in res]
    vul = out.cls != 'SECURE'
    had = d.vulnerable_lines.str.len() > 0
    lost_all = vul & had & (out.vulnerable_lines.str.len() == 0)
    lost_some = vul & had & (out.vulnerable_lines.str.len() < d.vulnerable_lines.map(lambda v: len(set(v))))
    print(f'    code changed: {int((out.code != d.code).sum())} of {len(d)} '
          f'| methods with comments: {sum(item[3] > 0 for item in res)} '
          f'| comments removed: {sum(item[3] for item in res)}')
    print(f'    methods with a removed annotation: {sum(item[4] > 0 for item in res)} '
          f'| annotations removed: {sum(item[4] for item in res)}')
    print(f'    lines: {int(d.code.str.count(chr(10)).sum() + len(d))} -> {int(out.code.str.count(chr(10)).sum() + len(d))} '
          f'| characters: {int(d.code.str.len().sum())} -> {int(out.code.str.len().sum())}')
    print(f'    vulnerable methods whose vulnerable_lines lost some lines (they were comment or empty lines): '
          f'{int(lost_some.sum())}, lost ALL of them: {int(lost_all.sum())} '
          f'{out[lost_all].split.value_counts().to_dict()} {out[lost_all].source.value_counts().to_dict()}')
    return out


# the data file
def build_dataset(raw, version='v2'):
    """'clean' = step 1 only; 'v2' = steps 1, 2 and 3."""
    step1 = remove_test_code(raw)
    show('step 1  remove unit-test code (all splits)', raw, step1)
    if version == 'clean':
        return step1
    step2 = remove_broken(step1)
    show('step 2  remove broken extractions (train only)', step1, step2)
    step3 = normalise(step2)
    show('step 3  normalise the code format (all splits)', step2, step3)
    return step3


# the random split (column split_random), checked before training on it
def class_table(df, col):
    """{split: [methods per class]} for the split column `col`."""
    from .config import LABELS
    table = pd.crosstab(df[col], df.y).reindex(index=list(SPLITS), columns=LABELS, fill_value=0)
    return {split: [int(n) for n in table.loc[split]] for split in SPLITS}


def pairs_across(df, col, a='train', b='test'):
    """Number of vulnerable/fixed pairs split across `a` and `b` (a leak if not 0)."""
    splits_of_pair = df[df.pair_key.notna()].groupby('pair_key')[col].agg(set)
    return int(splits_of_pair.map(lambda s: a in s and b in s).sum())


# step 5b: source balancing (train only, off by default).
# The vulnerable share is 35% in CVEfixes but 5% in MegaVul, so the source alone predicts the label.
# Secure weights are scaled per source so every source has the same weighted share.
def weighted_vulnerable_share(train):
    """{source: weighted share of vulnerable methods}"""
    secure = train.y == 'SECURE'
    return {source: float((~secure & (train.source == source)).sum() /
                     max(1e-9, (~secure & (train.source == source)).sum()
                         + train.loc[secure & (train.source == source), 'w'].sum()))
            for source in sorted(train.source.unique())}


def source_balance_weights(train):
    out = train.copy()
    secure = out.y == 'SECURE'
    vuln_share = (~secure).sum() / len(out)
    for source in out.source.unique():
        mask = out.source == source
        n_vuln, secure_weight = int((mask & ~secure).sum()), out.loc[mask & secure, 'w'].sum()
        if n_vuln and secure_weight:
            out.loc[mask & secure, 'w'] *= n_vuln * (1 - vuln_share) / (vuln_share * secure_weight)
    out.loc[secure, 'w'] *= secure.sum() / out.loc[secure, 'w'].sum()
    return out


# step 7: class balancing (train only). 87% of the chunks are SECURE, so without it the model can just say "secure".
def class_weight_vector(train_chunks, n_classes=5):
    counts = np.bincount([chunk[2] for chunk in train_chunks], minlength=n_classes)
    return counts.sum() / (n_classes * np.maximum(counts, 1))


def balance_classes(train_chunks, recipe, n_classes=5):
    """-> (train chunks, class weights). 'weights' keeps the chunks; 'oversample' repeats small classes."""
    if recipe.balance == 'weights':
        return train_chunks, class_weight_vector(train_chunks, n_classes)
    if recipe.balance == 'oversample':
        counts = np.bincount([chunk[2] for chunk in train_chunks], minlength=n_classes)
        factor = np.clip(counts.max() // np.maximum(counts, 1), 1, recipe.oversample_cap)
        out = [chunk for chunk in train_chunks for _ in range(int(factor[chunk[2]]))]
        return out, class_weight_vector(out, n_classes)
    raise ValueError(f"recipe.balance must be 'weights' or 'oversample', not {recipe.balance!r}")


def show_balance(train_chunks, recipe, labels):
    before = np.bincount([c[2] for c in train_chunks], minlength=len(labels))
    out, weights = balance_classes(train_chunks, recipe, len(labels))
    after = np.bincount([c[2] for c in out], minlength=len(labels))
    print(f'step 7  class balancing (train only), balance={recipe.balance!r}' +
          (f', oversample_cap={recipe.oversample_cap}' if recipe.balance == 'oversample' else ''))
    for label, n_before, n_after, weight in zip(labels, before, after, weights):
        print(f'    {label:7s} train chunks {n_before:6d} -> {n_after:6d}   class weight {weight:6.2f}')
    print(f'    total  {before.sum():6d} -> {after.sum():6d} | val and test: not touched')


def report_training_steps(path, tok, recipe, expected_counts):
    """Runs steps 4-7 with the training code itself and prints the counts."""
    from .data import chunking, load, prepare
    df = prepare.add_features(load.load_clean(path, expected_counts), tok)
    tr, va, te = prepare.make_splits(df, recipe)
    show('step 4  drop trivial vulnerable methods (train only)', df.rename(columns={'y': 'cls'}),
         pd.concat([tr, va, te]).rename(columns={'y': 'cls'}))
    secure = tr[tr.y == 'SECURE']
    print('step 5  length weights (train only, secure methods): '
          f'min {secure.w.min():.2f} | median {secure.w.median():.2f} | '
          f'max {secure.w.max():.2f} | mean {secure.w.mean():.2f}')
    before = weighted_vulnerable_share(prepare.v2_prepare(df[df.split == 'train'], recipe))
    print(f'step 5b source balancing (train only), source_balance={recipe.source_balance}: '
          f'weighted vulnerable share per source')
    print('    before: ' + ' | '.join(f'{source} {share:.3f}' for source, share in before.items()))
    if recipe.source_balance:
        print('    after:  ' + ' | '.join(f'{source} {share:.3f}' for source, share in weighted_vulnerable_share(tr).items()) +
              f' | secure weights: max {secure.w.max():.2f}')
    chunks = chunking.build_all_chunks(tok, (tr, va, te), recipe)
    chunk_info = chunking.fingerprint(chunks)
    print('step 6  chunks:', ' | '.join(f'{split} {len(split_df)} methods -> {chunk_info[split][0]} chunks'
                                        for split, split_df in zip(SPLITS, (tr, va, te))))
    from .config import LABELS
    show_balance(chunks[0], recipe, LABELS)
    return chunk_info
