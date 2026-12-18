"""Features and the v2 preparation. Only train is changed; val and test never are."""
import re

import numpy as np


def strip_comments(s):
    s = re.sub(r'/\*.*?\*/', ' ', s, flags=re.S)
    return re.sub(r'//[^\n]*', ' ', s)


TRIVIAL = [r'return\s+(this\.)?[\w.]+',                                   # return a field
           r'return\s+(true|false|null|-?\d+|"[^"]*")',                     # return a constant
           r'(this\.)?\w+\s*=\s*(this\.)?\w+',                              # plain assignment
           r'super\(\s*[\w,\s]*\)', r'this\(\s*[\w,\s]*\)',                 # super(...) / this(...)
           r'(Preconditions\.checkNotNull|Objects\.requireNonNull)\(\s*\w+\s*\)']   # null check


def is_trivial(code):
    """At most 4 statements, all of them plain returns, field assignments, super()/this() calls or null checks."""
    text = strip_comments(str(code))
    open_at, close_at = text.find('{'), text.rfind('}')
    if open_at < 0 or close_at <= open_at:
        return False
    statements = [stmt.strip() for stmt in text[open_at + 1:close_at].split(';') if stmt.strip()]
    return len(statements) <= 4 and all(any(re.fullmatch(pattern, stmt, flags=re.S) for pattern in TRIVIAL)
                                        for stmt in statements)


def add_features(df, tok):
    df = df.copy()
    df['ntok'] = [len(tok(str(code), add_special_tokens=False)['input_ids']) for code in df.source_code]
    df['trivial'] = df.source_code.map(is_trivial)
    df['w'] = 1.0
    return df


def v2_prepare(train, recipe):
    """Drop trivial vulnerable methods; weight secure methods so their length distribution matches the vulnerable ones."""
    n_bins = recipe.length_bins
    kept = train[~(train.trivial & (train.y != 'SECURE'))].copy()
    edges = np.unique(np.quantile(kept.loc[kept.y != 'SECURE', 'ntok'], np.linspace(0, 1, n_bins + 1)))
    edges[0], edges[-1] = -np.inf, np.inf
    kept['lbin'] = np.digitize(kept.ntok, edges[1:-1])
    n_vuln = kept[kept.y != 'SECURE'].groupby('lbin').size()
    n_secure = kept[kept.y == 'SECURE'].groupby('lbin').size()
    bin_weight = (((kept.y == 'SECURE').sum() / (kept.y != 'SECURE').sum() * n_vuln / n_secure)
                  .reindex(range(n_bins)).fillna(1.0).clip(upper=recipe.max_weight))
    kept['w'] = np.where(kept.y == 'SECURE', kept.lbin.map(bin_weight), 1.0)
    kept.loc[kept.y == 'SECURE', 'w'] *= (kept.y == 'SECURE').sum() / kept.loc[kept.y == 'SECURE', 'w'].sum()
    return kept


def make_splits(df, recipe, col='split'):
    """(train after v2, val, test). Call add_features first."""
    tr = v2_prepare(df[df[col] == 'train'], recipe)
    if recipe.source_balance:
        from ..preprocessing import source_balance_weights
        tr = source_balance_weights(tr)
    return (tr, df[df[col] == 'val'].copy(), df[df[col] == 'test'].copy())
