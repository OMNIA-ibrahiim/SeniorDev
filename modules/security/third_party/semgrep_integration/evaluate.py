"""Evaluate the Semgrep integration on the OWASP Benchmark for Java (v1.2).

Run from the project root (venv active):
    python evaluate.py --benchmark C:\\path\\to\\BenchmarkJava                 # project custom + bundled community rules
    python evaluate.py --benchmark C:\\path\\to\\BenchmarkJava --community PATH # add optional local community rules
    python evaluate.py --benchmark C:\\path\\to\\BenchmarkJava --no-custom      # omit custom rules (provide --community or --registry)
    python evaluate.py --benchmark C:\\path\\to\\BenchmarkJava --reuse          # skip the scan, reuse saved findings

How a test case is scored (one decision per servlet file):
    predicted = positive  if the file has >= 1 finding whose vulnerability_type matches the test's category
    real      = the 'real vulnerability' column of expectedresults-1.2.csv
Only the 4 categories we support are scored: cmdi (CWE-78), pathtraver (CWE-22), sqli (CWE-89), xss (CWE-79).

DEV / HELD-OUT split: every test case is put in 'dev' (30%) or 'heldout' (70%) by a fixed hash of its name.
Rule: look at errors and tune rules ONLY with the dev split. Report the final numbers on heldout.
"""
import argparse
import csv
import hashlib
import json
import shutil
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))
from semgrep_integration import run_semgrep, normalize  # noqa: E402
from semgrep_integration.config import resolve_configs  # noqa: E402

CATEGORY_TO_TYPE = {"cmdi": "os_command_injection", "pathtraver": "path_traversal",
                    "sqli": "sql_injection", "xss": "xss"}
CATEGORY_CWE = {"cmdi": "CWE-78", "pathtraver": "CWE-22", "sqli": "CWE-89", "xss": "CWE-79"}
DEV_PERCENT = 30


def split_of(test_name):
    h = int(hashlib.md5(test_name.encode("utf-8")).hexdigest(), 16) % 100
    return "dev" if h < DEV_PERCENT else "heldout"


def load_expected(csv_path):
    rows = {}
    with open(csv_path, encoding="utf-8", newline="") as fh:
        for r in csv.reader(fh):
            if not r or r[0].startswith("#"):
                continue
            name, category, real = r[0].strip(), r[1].strip(), r[2].strip().lower() == "true"
            if category in CATEGORY_TO_TYPE:
                rows[name] = {"category": category, "real": real}
    return rows


def metrics(tp, fp, tn, fn):
    div = lambda a, b: round(a / b, 4) if b else None   # noqa: E731
    recall, fpr = div(tp, tp + fn), div(fp, fp + tn)
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn, "N": tp + fp + tn + fn,
            "accuracy": div(tp + tn, tp + fp + tn + fn),
            "precision": div(tp, tp + fp),
            "recall_TPR": recall,
            "specificity_TNR": div(tn, tn + fp),
            "FPR": fpr,
            "F1": div(2 * tp, 2 * tp + fp + fn),
            "benchmark_score_TPR_minus_FPR": round(recall - fpr, 4) if recall is not None and fpr is not None else None}


def score(per_test, which):
    """per_test: list of dicts. which: 'all' | 'dev' | 'heldout'. Returns {category: metrics, 'OVERALL': metrics}."""
    counts = defaultdict(lambda: [0, 0, 0, 0])   # tp fp tn fn
    for t in per_test:
        if which != "all" and t["split"] != which:
            continue
        c = counts[t["category"]]
        if t["real"] and t["predicted"]:
            c[0] += 1
        elif not t["real"] and t["predicted"]:
            c[1] += 1
        elif not t["real"] and not t["predicted"]:
            c[2] += 1
        else:
            c[3] += 1
    out = {cat: metrics(*c) for cat, c in sorted(counts.items())}
    total = [sum(c[i] for c in counts.values()) for i in range(4)]
    out["OVERALL_micro"] = metrics(*total)
    scores = [m["benchmark_score_TPR_minus_FPR"] for k, m in out.items() if k != "OVERALL_micro" and m["benchmark_score_TPR_minus_FPR"] is not None]
    out["OVERALL_micro"]["avg_category_benchmark_score"] = round(sum(scores) / len(scores), 4) if scores else None
    return out


def print_table(title, res):
    print(f"\n=== {title} ===")
    print(f"{'category':14}{'TP':>5}{'FP':>5}{'TN':>5}{'FN':>5}{'N':>6}{'acc':>8}{'prec':>8}{'recall':>8}{'FPR':>8}{'F1':>8}{'TPR-FPR':>9}")
    f = lambda v: "   n/a  " if v is None else f"{v:8.3f}"   # noqa: E731
    for cat, m in res.items():
        print(f"{cat:14}{m['TP']:5}{m['FP']:5}{m['TN']:5}{m['FN']:5}{m['N']:6}{f(m['accuracy'])}{f(m['precision'])}"
              f"{f(m['recall_TPR'])}{f(m['FPR'])}{f(m['F1'])}{f(m['benchmark_score_TPR_minus_FPR'])[:9]:>9}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark", required=True, help="folder of BenchmarkJava (contains expectedresults-1.2.csv)")
    ap.add_argument("--registry", action="store_true", help="also use p/java from the Semgrep registry (internet)")
    ap.add_argument("--extra-config", action="append", default=[],
                    help="extra Semgrep rules (folder, file or registry id). Can be repeated")
    ap.add_argument("--community", default=None, help="override bundled community Java rules")
    ap.add_argument("--no-community", action="store_true", help="use only project custom rules")
    ap.add_argument("--no-custom", action="store_true", help="do NOT use our custom rules")
    ap.add_argument("--scan-all", action="store_true",
                    help="scan ALL 2,740 Benchmark files (default: only the 4 supported categories)")
    ap.add_argument("--reuse", action="store_true", help="reuse output/benchmark_findings.json instead of scanning")
    ap.add_argument("--outdir", default=str(ROOT / "output"))
    args = ap.parse_args()

    bench = Path(args.benchmark)
    csv_path = bench / "expectedresults-1.2.csv"
    testcode = bench / "src" / "main" / "java" / "org" / "owasp" / "benchmark" / "testcode"
    if not csv_path.exists() or not testcode.exists():
        sys.exit(f"Cannot find expectedresults-1.2.csv or the testcode folder under {bench}")
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    findings_path = outdir / "benchmark_findings.json"

    if args.reuse and findings_path.exists():
        out = json.loads(findings_path.read_text(encoding="utf-8"))
        print("reusing", findings_path)
    else:
        configs, custom, rulesets = resolve_configs(ROOT, args.no_custom, args.no_community, args.community,
                                                    args.registry, args.extra_config)
        scan_dir = testcode
        if not args.scan_all:
            # copy only the test files of the 4 supported categories into a folder and scan that folder
            scan_dir = outdir / "benchmark_4_categories"
            shutil.rmtree(scan_dir, ignore_errors=True)
            scan_dir.mkdir(parents=True)
            names = load_expected(csv_path)
            missing = [n for n in names if not (testcode / f"{n}.java").exists()]
            if missing:
                sys.exit(f"{len(missing)} test files from the csv are missing in {testcode}, e.g. {missing[0]}")
            for n in names:
                shutil.copy2(testcode / f"{n}.java", scan_dir / f"{n}.java")
            print(f"copied {len(names)} test files of the 4 categories to {scan_dir}")
        print("scanning", scan_dir, "(this can take a few minutes)...")
        raw, info = run_semgrep(scan_dir, configs, logs_dir=ROOT / "logs" / "benchmark", timeout_s=3600)
        out = normalize(raw, scan_dir, "owasp-benchmark-1.2", rulesets, custom,
                        logs_path=info["logs_path"], duration_s=info["duration_s"])
        findings_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"scan done in {info['duration_s']}s, status={out['status']}, findings={out['summary']['total']}")

    expected = load_expected(csv_path)
    by_file = defaultdict(list)
    for f in out["findings"]:
        by_file[Path(f["location"]["file"]).stem].append(f)

    per_test, cross = [], 0
    for name in sorted(expected):
        e = expected[name]
        wanted = CATEGORY_TO_TYPE[e["category"]]
        fs = by_file.get(name, [])
        hit = [f for f in fs if f["vulnerability_type"] == wanted]
        cross += sum(1 for f in fs if f["vulnerability_type"] != wanted)
        per_test.append({"test": name, "category": e["category"], "expected_cwe": CATEGORY_CWE[e["category"]],
                         "real": e["real"], "predicted": bool(hit), "split": split_of(name),
                         "rules_fired": ";".join(sorted({f["rule_id"] for f in fs}))})

    with open(outdir / "benchmark_per_test.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(per_test[0].keys()))
        w.writeheader()
        w.writerows(per_test)

    results = {w: score(per_test, w) for w in ("all", "dev", "heldout")}
    results["note"] = {"cross_type_findings_not_scored": cross, "dev_percent": DEV_PERCENT,
                       "scanner_version": out["scanner"]["version"], "scan_status": out["status"]}
    (outdir / "benchmark_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    for w in ("all", "dev", "heldout"):
        print_table(f"{w.upper()}", results[w])
    print(f"\nfindings of another in-scope type inside a test of a different category (not scored): {cross}")
    errors = [t for t in per_test if t["real"] != t["predicted"]]
    print(f"errors: {len(errors)} (FN={sum(1 for t in errors if t['real'])}, FP={sum(1 for t in errors if not t['real'])}) "
          f"-> see output/benchmark_per_test.csv (columns real vs predicted)")
    print("saved to", outdir)


if __name__ == "__main__":
    main()
