# Test and OWASP Benchmark results

## Automated tests

Result: **18 passed** using Python 3.12.3, pytest 9.2.0, and Semgrep 1.187.0.

## OWASP Benchmark Java 1.2

The benchmark was run on the four supported categories (1,478 cases) using **only the project's custom rules** from rules/seniordev_java.yaml. Semgrep status was scanned; scan time was 34.255 seconds; normalized findings: 994.

| Split | Cases | TP | FP | TN | FN | Accuracy | Precision | Recall | FPR | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All | 1,478 | 574 | 389 | 312 | 203 | 0.5995 | 0.5961 | 0.7387 | 0.5549 | 0.6598 |
| Dev | 442 | 172 | 118 | 91 | 61 | 0.5950 | 0.5931 | 0.7382 | 0.5646 | 0.6577 |
| Heldout | 1,036 | 402 | 271 | 221 | 142 | 0.6014 | 0.5973 | 0.7390 | 0.5508 | 0.6606 |

Per-category counts (TP / FP / TN / FN):

| Category | All | Heldout |
|---|---|---|
| OS command injection (CWE-78) | 75 / 59 / 66 / 51 | 55 / 45 / 47 / 30 |
| Path traversal (CWE-22) | 96 / 83 / 52 / 37 | 69 / 52 / 31 / 27 |
| SQL injection (CWE-89) | 255 / 160 / 72 / 17 | 175 / 108 / 57 / 15 |
| XSS (CWE-79) | 148 / 87 / 122 / 98 | 103 / 66 / 86 / 70 |

The detailed standardized findings are in benchmark_findings.json, aggregate metrics in benchmark_metrics.json, per-test truth/prediction rows in benchmark_per_test.csv, raw Semgrep JSON in semgrep_raw.json, and the test log in pytest_results.txt.

These are candidate-generation results. The false-positive rate is substantial, so findings should be passed through the project's later data-flow/reachability stages.