# Contract: Security Analysis

**Owner:** @username
**Status:** Draft

## Purpose
Classify every Java method of a file (or a list of methods) as SECURE, CWE-89, CWE-79, CWE-78 or CWE-22, with the Semgrep findings of that method.

## Input
One of the three, through `modules/security/scripts/predict.py` or `seniordev_sec.inference.Predictor`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `path` | string | one of the three | a `.java` file (`predict_file`); every method and constructor with a body is classified |
| `code` | string | one of the three | a class or a bare method as text (`predict_code`) |
| `methods[]` | list | one of the three | one item per method (`predict_methods`): a code string, or `{code, file?, name?, start_line?, end_line?}` |
| `methods[].code` | string | yes (in a list item) | the code of one method |
| `methods[].file`, `name`, `start_line`, `end_line` | string / int | no | copied to the output |

## Output
`{ "schema_version": 1, "results": [...], "warnings": [...] }`, one result per method. Full schema: `modules/security/docs/OUTPUT_SCHEMA.md`.

| Field | Type | Description |
|-------|------|-------------|
| `file`, `method_name`, `start_line`, `end_line` | string / int / null | where the method is (lines are 1-based in the file) |
| `predicted_class` | string | `SECURE`, `CWE-89`, `CWE-79`, `CWE-78` or `CWE-22` (argmax of the 5 probabilities) |
| `is_vulnerable` | bool | `predicted_class != "SECURE"` |
| `score` | float | probability of `predicted_class`; a model score, not calibrated |
| `probabilities` | object | the 5 probabilities, sum 1 |
| `vulnerability_score` | float | `1 - P(SECURE)`, used to rank methods |
| `semgrep.status` | string | `ok`, `scanned_with_errors` or `not_scanned` |
| `semgrep.findings[]` | list | `rule_id`, `rule_source`, `cwe`, `severity`, `message`, `line_in_method`, `line`, `used_in_context` |
| `cwe_info` | object / null | `id`, `name`, `short_description`, `typical_fix`, `mitre_url`, `example_cves[]`; null for SECURE |
| `chunks` | int | number of windows scored for the method |
| `model_version` | object | `code_hash`, `data_sha256`, `seed`, `arm`, `trained_on` |

## Errors
| Condition | Behavior |
|-----------|----------|
| Semgrep not installed, or not version 1.187.0 | `SemgrepNotAvailable` (CLI exit code 2), no result: the model needs its findings |
| The frozen rule files changed (sha256 differs from `model_card.json`) | `InferenceError` (exit 2), no result |
| Model folder without `model/` or `model_card.json`, or a card that does not match the code | `InferenceError` (exit 2) |
| A list item without code | `InferenceError` (exit 2) |
| Java with syntax errors | the methods that parse are classified; a message in `warnings` |
| Semgrep could not fully parse a method | `semgrep.status = "scanned_with_errors"`, a message in `warnings`; the method is still classified |

## Example

    {
      "input": { "path": "results/demo_sqli_before.java" },
      "output": {
        "schema_version": 1,
        "results": [{
          "file": "results/demo_sqli_before.java", "method_name": "getUser", "start_line": 5, "end_line": 9,
          "predicted_class": "CWE-89", "is_vulnerable": true, "score": 0.994,
          "probabilities": { "SECURE": 0.003, "CWE-89": 0.994, "CWE-79": 0.001, "CWE-78": 0.001, "CWE-22": 0.001 },
          "vulnerability_score": 0.997,
          "semgrep": { "status": "ok", "errors": [], "findings": [{
            "rule_id": "seniordev-java-sql-injection", "rule_source": "custom", "cwe": "CWE-89", "severity": "high",
            "message": "Untrusted input reaches a SQL statement built as a string. Use PreparedStatement with bound parameters.",
            "line_in_method": 4, "line": 8, "used_in_context": true }] },
          "cwe_info": { "id": "CWE-89", "...": "see OUTPUT_SCHEMA.md" },
          "chunks": 1,
          "model_version": { "code_hash": "f2988d74531c393d", "seed": 1, "arm": "semgrep", "...": "..." }
        }],
        "warnings": []
      }
    }

(Numbers rounded from `modules/security/results/demo_sqli_before_prediction.json`, a real run of the final model.)

## Depends on / consumed by
- Receives from: Repository Indexing (the changed methods; today a `.java` file or a list of methods).
- Sends to: Verification Sandbox and RAG (the findings).
- Not yet: the `finding_id`, `run_id`, `location.symbol_id` and `reachability` fields of the draft in section 5.4 below are not produced yet.

Draft interfaces: docs/dry-run-01-sql-injection.md (section 5).
