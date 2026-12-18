# SeniorDev Semgrep Integration

This package scans Java repositories with Semgrep, standardizes findings as JSON, and maps in-scope findings to the project's four supported vulnerability categories:

| Vulnerability | CWE |
|---|---|
| SQL injection | CWE-89 |
| Path traversal | CWE-22 |
| Cross-site scripting (XSS) | CWE-79 |
| OS command injection | CWE-78 |

## Default rules

The default scan combines the SeniorDev custom rules in rules/seniordev_java.yaml with the bundled Semgrep Java community rules in semgrep-community-rules/java. The Semgrep Rules License notice is included in semgrep-community-rules/LICENSE.

Only findings mapped to the four supported categories leave the normalizer; other categories are counted in summary.dropped_out_of_scope. Duplicate detections are merged, with additional rule IDs retained in also_matched_by.

## Setup

Requirements: Python 3.10+ and Semgrep 1.187.0.

    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt

## Run the demo

    python run_demo.py

This scans the safe and vulnerable samples with both rule sources and writes output/semgrep_findings.json. The JSON follows schemas/semgrep_output.schema.json.

Use only the SeniorDev custom rules with:

    python run_demo.py --no-community

## Run tests

    python -m pytest -q tests

## Evaluate on OWASP Benchmark Java 1.2

Provide a local BenchmarkJava folder containing expectedresults-1.2.csv, then run:

    python evaluate.py --benchmark C:\path\to\BenchmarkJava

The default evaluator uses both custom and bundled community rules. Add --no-community for custom-only results. The evaluator scores the 1,478 cases in the four supported categories and saves normalized findings, per-case predictions, and metrics.

## Latest run

The actual test and evaluation outputs are included in evaluation_results. The summary report is evaluation_results/evaluation_report.md. A separate evaluation_results_custom_only folder is included for comparison.

Semgrep is used as a candidate generator. The custom taint rules follow flows within one method; the project's later data-flow/reachability stages are responsible for interprocedural analysis. The mixed ruleset improves recall but produces a high false-positive rate, so downstream filtering remains important.