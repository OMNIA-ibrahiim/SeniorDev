"""Build src/seniordev_sec/cwe_info.json (name, description, MITRE link and example CVEs for the 4 CWEs).
The example CVEs come from the train split only, so nothing from val or test is shown to users."""
import hashlib
import json
import re
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'src' / 'seniordev_sec' / 'cwe_info.json'
N_EXAMPLES = 5
INFO = {
    'CWE-89': {'name': "SQL Injection (Improper Neutralization of Special Elements used in an SQL Command)",
               'short_description': 'User-controlled text is put into a SQL (or JPQL/HQL) query, so the user can change what the query does.',
               'typical_fix': 'Use a PreparedStatement or bound parameters instead of building the query with string concatenation.'},
    'CWE-79': {'name': "Cross-site Scripting (Improper Neutralization of Input During Web Page Generation)",
               'short_description': "User-controlled text is written into a web page without escaping, so it can run as script in another user's browser.",
               'typical_fix': 'Escape or encode the value for the place it is written to (HTML text, attribute, JavaScript, URL).'},
    'CWE-78': {'name': "OS Command Injection (Improper Neutralization of Special Elements used in an OS Command)",
               'short_description': 'User-controlled text reaches a shell or process call (or an engine that can start one), so the user can run commands.',
               'typical_fix': 'Do not build commands from user text; pass fixed arguments as a list, validate against an allow-list, or disable the engine feature.'},
    'CWE-22': {'name': "Path Traversal (Improper Limitation of a Pathname to a Restricted Directory)",
               'short_description': "User-controlled file names such as '../..' let the code read or write files outside the intended folder.",
               'typical_fix': 'Normalize the path and check that it stays inside the allowed base folder; reject separators and "..".'},
}


def main():
    data = ROOT / 'final_dataset_v2.jsonl'
    df = pd.read_json(data, lines=True, dtype={'sample_id': str})
    train_vuln = df[(df.split == 'train') & (df.cls != 'SECURE')]
    train_vuln = train_vuln[train_vuln.cve_id.astype(str).str.fullmatch(r'CVE-\d{4}-\d{4,}')]
    cwes = {}
    for cwe, meta in INFO.items():
        top = train_vuln[train_vuln.cls == cwe].groupby('cve_id').agg(n=('sample_id', 'size'), project=('project', 'first')).reset_index()
        top = top.sort_values(['n', 'cve_id'], ascending=[False, True])
        top = top.drop_duplicates('project').head(N_EXAMPLES)
        num = cwe.split('-')[1]
        cwes[cwe] = {'id': cwe, **meta, 'mitre_url': f'https://cwe.mitre.org/data/definitions/{num}.html',
                     'example_cves': [{'cve_id': c, 'project': project, 'nvd_url': f'https://nvd.nist.gov/vuln/detail/{c}'}
                                     for c, project in zip(top.cve_id, top.project)]}
    out = {'about': 'Static information about the 4 CWEs the model knows. example_cves: CVEs of the TRAIN split of final_dataset_v2.jsonl '
                    '(the CVEs with the most train methods, one per project), built by scripts/build_cwe_info.py.',
           'example_cves_source': {'file': 'final_dataset_v2.jsonl', 'split': 'train',
                                   'sha256': hashlib.sha256(data.read_bytes()).hexdigest()},
           'cwes': cwes}
    assert all(re.fullmatch(r'CVE-\d{4}-\d+', example['cve_id']) for c in cwes.values() for example in c['example_cves'])
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding='utf-8')
    print(OUT, {cwe_id: [example['cve_id'] for example in entry['example_cves']] for cwe_id, entry in cwes.items()})


if __name__ == '__main__':
    main()
