# Output of the model: JSON schema (for the team)

Produced by `scripts/predict.py` and by `seniordev_sec.inference.Predictor` (`predict_file`, `predict_code`, `predict_methods`).

```
python scripts/predict.py <file.java> --model <final_model folder> --out result.json
python scripts/predict.py <methods.json> --model <final_model folder> --out result.json     # a list of methods, see "Input"
```
```python
from seniordev_sec.inference import Predictor
p = Predictor("final_model")                      # folder with model/ and model_card.json
p.predict_file("A.java") | p.predict_code("class A {...}") | p.predict_methods([...])   # -> the dict below
```

Semgrep 1.187.0 must be installed (`python -m pip install semgrep==1.187.0`). Without it, with another version, or with changed rule
files the call fails with a clear error (CLI exit code 2): the model reads the Semgrep findings, so there is no "no finding" fallback.

## Input
| Kind | How |
|---|---|
| a `.java` file | `predict_file(path)` / `predict.py A.java`. Every method and constructor **with a body** is classified; abstract methods are skipped; methods inside anonymous or local classes belong to the method that holds them. |
| a code string | `predict_code(text)`: a class, or a bare method |
| a list of methods (for the diff parser) | `predict_methods([...])` / `predict.py methods.json`. Each item is the code of one method (string) **or** an object `{"code": "...", "file": "A.java", "name": "find", "start_line": 13, "end_line": 18}` (only `code` is required; the others are copied to the output) |

## Top level
| Field | Type | Meaning |
|---|---|---|
| `schema_version` | int | `1` |
| `results` | list | one object per method, in file order (list input: in input order) |
| `warnings` | list of string | things to know: a file with syntax errors, a method Semgrep could not fully parse, ... |

## One method (`results[i]`)
| Field | Type | Meaning |
|---|---|---|
| `file` | string or null | the file given / read |
| `method_name` | string or null | |
| `start_line`, `end_line` | int or null | 1-based lines in `file` (null when the input did not give them) |
| `predicted_class` | string | `SECURE`, `CWE-89`, `CWE-79`, `CWE-78` or `CWE-22`: the argmax of the 5 probabilities |
| `is_vulnerable` | bool | `predicted_class != "SECURE"` |
| `score` | float | the probability of `predicted_class`. It is a model score, **not calibrated**: do not read it as a confidence |
| `probabilities` | object | the 5 probabilities (sum 1), keys in the order SECURE, CWE-89, CWE-79, CWE-78, CWE-22 |
| `vulnerability_score` | float | `1 - P(SECURE)`: the score used to rank methods (PR-AUC in the reports) |
| `semgrep.status` | string | `ok`, `scanned_with_errors` (Semgrep warned while parsing this method; its findings were still used, as in training) or `not_scanned` |
| `semgrep.errors` | list | the Semgrep error types of this method (empty when `ok`) |
| `semgrep.findings[]` | list | one object per finding: `rule_id`, `rule_source` (`custom` or `community`), `cwe`, `severity`, `message`, `line_in_method` (1-based in the method), `line` (1-based in `file`, null when the start line is unknown), `used_in_context` (false when the flagged line was a comment, annotation or blank line removed before the model, so the model did not see it) |
| `cwe_info` | object or null | for a vulnerable prediction: `id`, `name`, `short_description`, `typical_fix`, `mitre_url`, `example_cves[]` (`cve_id`, `project`, `nvd_url`). Null for `SECURE`. The same data for all 4 CWEs: `src/seniordev_sec/cwe_info.json` |
| `chunks` | int | how many windows of the method were scored; the method takes the window with the lowest P(SECURE) |
| `model_version` | object | `code_hash` (training code), `data_sha256` (training data), `seed`, `arm`, `trained_on` |

Notes
- The example CVEs in `cwe_info` come from the **train** split only (`scripts/build_cwe_info.py`).
- The model was trained and tested on method level with the input described in `model_card.json`; it is a research model (test PR-AUC ~0.27 for baseline v2), so use `score` to rank methods, not as a verdict.

## Full example
(An illustration: the numbers were written by hand to show a vulnerable prediction; they are not the output of the real model.)

```json
{
  "schema_version": 1,
  "results": [
    {
      "file": "src/main/java/demo/Dao.java",
      "method_name": "find",
      "start_line": 13,
      "end_line": 18,
      "predicted_class": "CWE-89",
      "is_vulnerable": true,
      "score": 0.91,
      "probabilities": {
        "SECURE": 0.04,
        "CWE-89": 0.91,
        "CWE-79": 0.01,
        "CWE-78": 0.01,
        "CWE-22": 0.03
      },
      "vulnerability_score": 0.96,
      "semgrep": {
        "status": "ok",
        "errors": [],
        "findings": [
          {
            "rule_id": "seniordev-java-sql-injection",
            "rule_source": "custom",
            "cwe": "CWE-89",
            "severity": "high",
            "message": "Untrusted input reaches a SQL statement built as a string. Use PreparedStatement with bound parameters.",
            "line_in_method": 5,
            "line": 17,
            "used_in_context": true
          }
        ]
      },
      "cwe_info": {
        "id": "CWE-89",
        "name": "SQL Injection (Improper Neutralization of Special Elements used in an SQL Command)",
        "short_description": "User-controlled text is put into a SQL (or JPQL/HQL) query, so the user can change what the query does.",
        "typical_fix": "Use a PreparedStatement or bound parameters instead of building the query with string concatenation.",
        "mitre_url": "https://cwe.mitre.org/data/definitions/89.html",
        "example_cves": [
          {
            "cve_id": "CVE-2015-10047",
            "project": "kyuubl/school-register",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2015-10047"
          },
          {
            "cve_id": "CVE-2024-55238",
            "project": "open-metadata/openmetadata",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-55238"
          },
          {
            "cve_id": "CVE-2023-25157",
            "project": "geoserver/geoserver",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-25157"
          },
          {
            "cve_id": "CVE-2014-125047",
            "project": "tbezman/school-store",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2014-125047"
          },
          {
            "cve_id": "CVE-2014-125074",
            "project": "nayshlok/voyager",
            "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2014-125074"
          }
        ]
      },
      "chunks": 1,
      "model_version": {
        "code_hash": "f2988d74531c393d",
        "data_sha256": "f36ae5a5ac75dac53cb2f39f19fc31df4681f88d23ddf92637cfdd868efb5405",
        "seed": 1,
        "arm": "semgrep",
        "trained_on": "<date of the final_model run>"
      }
    }
  ],
  "warnings": []
}
```
