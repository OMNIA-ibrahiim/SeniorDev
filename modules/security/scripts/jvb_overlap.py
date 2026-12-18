"""Which of our val/test methods are also in JavaVulBench's train set (same code, project or CVE)?
Writes kaggle/jvb_overlap_project.json. Needs the JavaVulBench archive from Zenodo unpacked."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CM = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


def norm(s):
    return re.sub(r'\s+', '', CM.sub('', s or ''))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--jvb', required=True)
    parser.add_argument('--split', default='project')
    args = parser.parse_args()
    train = [json.loads(line) for line in open(Path(args.jvb) / 'javavulbench' / 'data' / 'splits' / args.split / 'train.jsonl',
                                               encoding='utf-8')]
    codes = {norm(item['source_code']) for item in train}
    projects = {item['repo_full_name'].lower() for item in train}
    cves = {item['cve_id'] for item in train}
    out = {}
    for line in open(ROOT / 'final_dataset_v2.jsonl', encoding='utf-8'):
        row = json.loads(line)
        if row['split'] in ('val', 'test'):
            out[row['sample_id']] = [int(norm(row['code']) in codes),             # same code
                                     int(row['project'].lower() in projects),     # same project
                                     int(row.get('cve_id') in cves)]              # same CVE
    dst = ROOT / 'kaggle' / f'jvb_overlap_{args.split}.json'
    dst.write_text(json.dumps(out, separators=(',', ':')), encoding='utf-8')
    print(len(out), 'methods ->', dst)
