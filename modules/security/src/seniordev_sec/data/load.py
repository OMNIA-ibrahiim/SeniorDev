"""Read the dataset and stop if the counts are not the expected ones (rule 6)."""
import pandas as pd

from ..config import EXPECTED_COUNTS, L2I

SPLITS = ('train', 'val', 'test')


def check_counts(df, expected=EXPECTED_COUNTS):
    got = {split: [int(len(group)), int((group.y != 'SECURE').sum())] for split, group in df.groupby('split')}
    if got != expected:
        raise ValueError(f'WRONG dataset version: found {got}, expected {expected} (split -> [methods, vulnerable])')


def load_clean(path, expected=EXPECTED_COUNTS):
    """All methods in file order. `vulnerable_lines` are 1-based inside the method, so `start_line` is set to 1;
    the real position in the source file stays in `file_start_line`."""
    df = pd.read_json(path, lines=True, dtype={'sample_id': str})
    df = df.rename(columns={'code': 'source_code', 'cls': 'y', 'project': 'group'})
    df['yi'] = df.y.map(L2I)
    df['pair_key'] = df['pair_id']
    df['secure_kind'] = df.secure_kind.fillna('')
    df['vulnerable_lines'] = df.vulnerable_lines.map(lambda v: v if isinstance(v, list) else [])
    df['file_start_line'] = df['start_line']
    df['start_line'] = 1
    check_counts(df, expected)
    return df
