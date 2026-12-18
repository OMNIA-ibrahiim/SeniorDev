"""Stage 1, steps 1-2: run the team Semgrep package once over every method of final_dataset.jsonl.

Each method is written to its own UTF-8 file wrapped in a class, so that it parses. Runner, normalizer and
community rules are the team package's own; the 4 custom rules are our wider copy (rules/seniordev_java_wide.yaml). The split is not used here.

python stage1_semgrep/code/1_run_semgrep.py --work C:/tmp/sg --out stage1_semgrep/results            # wider custom rules + community
python stage1_semgrep/code/1_run_semgrep.py --work C:/tmp/sg2 --out stage1_semgrep/results/extra_imports_check --imports     # check
Output: findings.jsonl (one row per merged finding, line = 1-based inside the method), scan_info.json
"""
import argparse
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / 'third_party' / 'semgrep_integration'
sys.path.insert(0, str(PKG / 'src'))
from semgrep_integration.config import resolve_configs     # noqa: E402
from semgrep_integration.normalize import normalize        # noqa: E402
from semgrep_integration.runner import run_semgrep         # noqa: E402

HEAD, TAIL = 'class SeniorDevWrapper {\n', '\n}\n'
# Check only (--imports): many community rules name types in full (java.io.File), which Semgrep matches only when the
# type is imported. Our methods have no imports, so this adds the same fixed list of well-known types to every file.
IMPORTS = ('java.io.File java.io.FileInputStream java.io.FileOutputStream java.io.FileReader java.io.FileWriter '
           'java.io.OutputStream java.io.PrintWriter java.io.RandomAccessFile java.nio.file.Path java.nio.file.Paths '
           'java.sql.CallableStatement java.sql.Connection java.sql.PreparedStatement java.sql.Statement '
           'java.util.List java.util.Map javax.jdo.PersistenceManager javax.servlet.ServletOutputStream '
           'javax.servlet.http.Cookie javax.servlet.http.HttpServletRequest javax.servlet.http.HttpServletResponse '
           'javax.ws.rs.PathParam javax.xml.transform.stream.StreamSource').split()

ap = argparse.ArgumentParser()
ap.add_argument('--data', default=str(ROOT / 'final_dataset.jsonl'))
ap.add_argument('--work', required=True, help='temporary folder for the wrapped methods (kept out of OneDrive)')
ap.add_argument('--out', default=str(ROOT / 'stage1_semgrep' / 'results'))
ap.add_argument('--sample', type=int, default=0, help='pilot: random N methods only')
ap.add_argument('--team-rules', action='store_true', help="use the team's custom rules as delivered instead of the wider copy")
ap.add_argument('--imports', action='store_true', help='check: add common imports to every file')
ap.add_argument('--timeout', type=int, default=14400)
a = ap.parse_args()
if a.imports:
    HEAD = ''.join(f'import {t};\n' for t in IMPORTS) + HEAD
OFFSET = HEAD.count('\n')                                # method line = file line - OFFSET

df = pd.read_json(a.data, lines=True, dtype={'sample_id': str})
if a.sample:
    df = df.sample(a.sample, random_state=0)
src, out = Path(a.work) / 'methods', Path(a.out)
if src.exists():
    shutil.rmtree(src)
src.mkdir(parents=True); out.mkdir(parents=True, exist_ok=True)
names = {}
for i, sid, code in zip(df.index, df.sample_id, df.code):
    fn = f'm{i:05d}.java'
    names[fn] = sid
    (src / fn).write_text(HEAD + code.replace('\r\n', '\n').replace('\r', '\n') + TAIL, encoding='utf-8', newline='\n')

configs, custom, rulesets = resolve_configs(PKG)                          # [team custom rules, community rules]
if not a.team_rules:
    configs[0], custom = str(ROOT / 'stage1_semgrep' / 'rules' / 'seniordev_java_wide.yaml'), ['seniordev_java_wide.yaml']
raw, info = run_semgrep(src, configs, logs_dir=Path(a.work) / 'logs', timeout_s=a.timeout)
res = normalize(raw, src, 'final_dataset', rulesets, custom, info['logs_path'], info['duration_s'])

scanned = {os.path.basename(p) for p in raw.get('paths', {}).get('scanned', [])}
err_rows = [{'sample_id': names.get(os.path.basename(str(e.get('path', '')))), 'type': e['type'][0] if isinstance(e.get('type'), list) else str(e.get('type')),
             'level': e.get('level'), 'rule_id': e.get('rule_id'), 'message': str(e.get('message', ''))[:200]}
            for e in raw.get('errors', [])]
with open(out / 'findings.jsonl', 'w', encoding='utf-8') as fh:
    for f in res['findings']:
        fh.write(json.dumps({'sample_id': names[f['location']['file']], 'rule_id': f['rule_id'],
                             'rule_source': f['rule_source'], 'cwe': f['cwe']['id'], 'severity': f['severity'],
                             'line': f['location']['start_line'] - OFFSET, 'end_line': f['location']['end_line'] - OFFSET,
                             'message': f['message'], 'also_matched_by': f['also_matched_by']}) + '\n')
json.dump({'methods': len(df), 'scanned': len(scanned), 'not_scanned': sorted(names[n] for n in set(names) - scanned),
           'summary': res['summary'], 'scanner': res['scanner'], 'duration_s': info['duration_s'], 'errors': err_rows},
          open(out / 'scan_info.json', 'w', encoding='utf-8'), indent=1)
print('methods', len(df), '| scanned', len(scanned), '|', info['duration_s'], 's')
print('summary', res['summary'])
print('errors by type', Counter((e['level'], e['type']) for e in err_rows).most_common(10),
      '| methods with an error', len({e['sample_id'] for e in err_rows}))
