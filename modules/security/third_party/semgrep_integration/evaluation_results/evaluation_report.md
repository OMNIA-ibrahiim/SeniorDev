# Final test and OWASP evaluation

The final package runs SeniorDev custom rules together with the bundled Semgrep Java community rules. The normalizer keeps only the four project categories: SQL injection (CWE-89), path traversal (CWE-22), OS command injection (CWE-78), and XSS (CWE-79).

## Automated tests

Result: **18 passed** using Python 3.12.3, pytest 9.2.0, and Semgrep 1.187.0. The real-scan tests are included in that count.

## Demo run

The default run_demo.py completed with status scanned. It reported 4 unique findings (one per CWE) and merged 3 overlapping rule matches. The output records the active ruleset as community:java and the custom rule file as rules/seniordev_java.yaml. Community matches merged with a custom finding are listed in also_matched_by, so the primary rule_id can still start with seniordev.

## OWASP Benchmark Java 1.2

Scanned all 1,478 test cases in the four supported categories. The active rule configuration was custom + bundled community; Semgrep version 1.187.0; scan time 69.876 seconds; standardized findings 1,724.

| Split | Cases | TP | FP | TN | FN | Accuracy | Precision | Recall | FPR | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All | 1,478 | 725 | 540 | 161 | 52 | 0.5995 | 0.5731 | 0.9331 | 0.7703 | 0.7101 |
| Dev | 442 | 218 | 163 | 46 | 15 | 0.5973 | 0.5722 | 0.9360 | 0.7800 | 0.7100 |
| Heldout | 1,036 | 507 | 377 | 115 | 37 | 0.6004 | 0.5735 | 0.9320 | 0.7663 | 0.7101 |

The detailed standardized findings are in benchmark_findings.json; benchmark_metrics.json has the full metric set by category and split; benchmark_per_test.csv contains one row per OWASP case; semgrep_raw.json is the raw scanner output; demo_findings.json is the small sample scan; pytest_results.txt records the test run.

## Comparison

The separately included evaluation_results_custom_only folder contains the fresh custom-only scan. On All, custom-only produced TP 574, FP 389, TN 312, FN 203. Combining community rules increased recall to 0.933 and also raised FPR to 0.770. Use the combined configuration as the requested default; review downstream false-positive filtering.

A copy of the Semgrep Rules License notice is bundled beside the community Java rules.