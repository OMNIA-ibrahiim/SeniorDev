"""Remove unit-test code from the dataset. final_dataset.jsonl is not changed; writes final_dataset_clean.jsonl.

Why: methods changed in a fix commit are labelled vulnerable / patched, so the unit tests of the fix got labels too.
A method is test code when its file is in a test source folder, its file is named *Test.java / *Tests.java / *TestCase.java /
*IT.java, or it has @Test. Files under src/main are kept (e.g. the testng plugin, testConnection()). The rule never looks at
the label, and it is applied in the same way to train, val and test. The split of the remaining methods does not change.
"""
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]


def is_test_code(d):
    p = d.file_path.fillna('').str.replace('\\', '/', regex=False)
    main = p.str.contains(r'(?:^|/)src/main/')
    return (p.str.contains(r'(?:^|/)src/(?:test|it|androidTest|integrationTest|functionalTest|testFixtures)[^/]*/')
            | (p.str.contains(r'(?:^|/)(?:test|tests|javatests|unittest|unittests)/') & ~main)
            | (p.str.contains(r'(?:Test|Tests|TestCase|IT)\.java$') & ~main)
            | d.code.str.contains(r'@Test\b'))


if __name__ == '__main__':
    d = pd.read_json(ROOT / 'final_dataset.jsonl', lines=True, dtype={'sample_id': str}); t = is_test_code(d); c = d[~t]
    c.to_json(ROOT / 'final_dataset_clean.jsonl', orient='records', lines=True)
    print(f'removed {int(t.sum())} methods ({int(d[t].is_vulnerable.sum())} labelled vulnerable) | left {len(c)}')
    print('\nremoved:\n', pd.crosstab(d[t].split, d[t].cls, margins=True)); print('\nleft:\n', pd.crosstab(c.split, c.cls, margins=True))
    print('\nprojects:', c.groupby('split').project.nunique().to_dict())
