"""Evaluate the final model and Semgrep alone on OWASP Benchmark Java, per file.
A file is vulnerable if any of its methods is. Nothing is tuned here (argmax, no threshold).
A rerun skips the files already in results/owasp_files.csv."""
import argparse
import random
import sys
from pathlib import Path

import torch  # noqa: F401  (import before pandas, or Windows fails to load torch)
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from seniordev_sec.inference import InferenceError, Predictor, extract_methods  # noqa: E402

CATS = {'sqli': 'CWE-89', 'xss': 'CWE-79', 'cmdi': 'CWE-78', 'pathtraver': 'CWE-22'}
CANDIDATES = [Path('C:/Users/asus/OneDrive/Desktop/SeniorDev_Semgrep_Integration_FINAL/semgrep_integration_final/OWASP-Benchmark'),
              ROOT / 'third_party' / 'OWASP-Benchmark', ROOT / 'OWASP-Benchmark']
RES = ROOT / 'results'


def find_owasp(arg):
    for p in ([Path(arg)] if arg else CANDIDATES):
        if (p / 'expectedresults-1.2.csv').exists():
            return p
    sys.exit('OWASP Benchmark not found: pass --owasp <folder with expectedresults-1.2.csv>')


def metrics(df, vcol):
    tp = int(((df.truth == 1) & (df[vcol] == 1)).sum())
    fn = int(((df.truth == 1) & (df[vcol] == 0)).sum())
    fp = int(((df.truth == 0) & (df[vcol] == 1)).sum())
    tn = int(((df.truth == 0) & (df[vcol] == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=round(precision, 4), recall=round(recall, 4),
                F1=round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
                FPR=round(fp / (fp + tn), 4) if fp + tn else 0.0)


def report(files):
    rows = []
    for system, col in (('model', 'model_vuln'), ('semgrep_alone', 'semgrep_vuln')):
        for name, sub in [(cwe, files[files.cwe == cwe]) for cwe in CATS.values()] + [('overall', files)]:
            rows.append(dict(system=system, cwe=name, files=len(sub), vulnerable_files=int(sub.truth.sum()),
                             **metrics(sub, col)))
    out = pd.DataFrame(rows)
    out.to_csv(RES / 'owasp_eval.csv', index=False)
    md = ['# OWASP Benchmark v1.2 (Java): file level\n',
          f'{len(files)} files of the 4 CWEs (sqli=89, xss=79, cmdi=78, pathtraver=22) and their safe cases. A file is vulnerable if any '
          'method is predicted vulnerable (any class, argmax). Semgrep alone = any finding on any method. Nothing was tuned here; '
          'no accuracy is reported.\n']
    for system in ('model', 'semgrep_alone'):
        system_rows = out[out.system == system].drop(columns='system')
        md += [f'## {system}\n',
               '| cwe | files | vulnerable | TP | FP | FN | TN | precision | recall | F1 | FPR |',
               '|---|' + '---:|' * 10]
        md += [f'| {row.cwe} | {row.files} | {row.vulnerable_files} | {row.TP} | {row.FP} | {row.FN} | {row.TN} '
               f'| {row.precision} | {row.recall} | {row.F1} | {row.FPR} |'
               for row in system_rows.itertuples()] + ['']
    (RES / 'owasp_eval.md').write_text('\n'.join(md), encoding='utf-8')
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--model', default=str(ROOT / 'final_model'))
    parser.add_argument('--owasp', default=None)
    parser.add_argument('--limit', type=int, default=None, help='evaluate only N files (a fixed shuffled order, seed 0)')
    parser.add_argument('--batch', type=int, default=25, help='files per Semgrep run')
    parser.add_argument('--device', default=None)
    args = parser.parse_args()
    owasp_dir = find_owasp(args.owasp)
    exp = pd.read_csv(owasp_dir / 'expectedresults-1.2.csv', skiprows=1, header=None, names=['test', 'cat', 'real', 'cwe'])
    exp = exp[exp.cat.isin(CATS)].copy()
    exp['truth'] = (exp.real.astype(str).str.lower() == 'true').astype(int)
    exp['cwe'] = exp.cat.map(CATS)
    order = sorted(exp.test)
    random.Random(0).shuffle(order)
    if args.limit:
        order = order[:args.limit]
    RES.mkdir(exist_ok=True)
    done_path = RES / 'owasp_files.csv'
    done = (pd.read_csv(done_path) if done_path.exists()
            else pd.DataFrame(columns=['test', 'cwe', 'truth', 'methods', 'model_vuln', 'semgrep_vuln', 'pred']))
    todo = [test for test in order if test not in set(done.test)]
    print(f'OWASP at {owasp_dir}: {len(exp)} files of the 4 CWEs ({int(exp.truth.sum())} vulnerable); '
          f'selected {len(order)}, done {len(order) - len(todo)}, to do {len(todo)}')
    if todo:
        try:
            predictor = Predictor(args.model, device=args.device)
        except InferenceError as e:
            sys.exit(f'ERROR: {e}')
        info = exp.set_index('test')
        src = owasp_dir / 'src' / 'main' / 'java' / 'org' / 'owasp' / 'benchmark' / 'testcode'
        for start in range(0, len(todo), args.batch):
            methods = []
            for test in todo[start:start + args.batch]:
                found, _ = extract_methods((src / f'{test}.java').read_text(encoding='utf-8', errors='replace'))
                methods += [dict(method, file=test) for method in found]
            res = predictor.predict_methods(methods)['results'] if methods else []
            by_file = {}
            for result in res:
                by_file.setdefault(result['file'], []).append(result)
            rows = []
            for test in todo[start:start + args.batch]:
                file_results = by_file.get(test, [])
                rows.append(dict(test=test, cwe=info.loc[test, 'cwe'], truth=int(info.loc[test, 'truth']),
                                 methods=len(file_results),
                                 model_vuln=int(any(result['is_vulnerable'] for result in file_results)),
                                 semgrep_vuln=int(any(result['semgrep']['findings'] for result in file_results)),
                                 pred=';'.join(sorted({result['predicted_class'] for result in file_results
                                                       if result['is_vulnerable']}))))
            done = pd.concat([done, pd.DataFrame(rows)], ignore_index=True)
            done.to_csv(done_path, index=False)
            print(f'  {len(done)} files done', flush=True)
    files = done[done.test.isin(order)].copy()
    out = report(files)
    print(out.to_string(index=False))
    print('wrote results/owasp_eval.csv, results/owasp_eval.md')


if __name__ == '__main__':
    main()
