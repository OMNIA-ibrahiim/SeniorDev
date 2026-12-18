# OWASP Benchmark v1.2 (Java): file level

1478 files of the 4 CWEs (sqli=89, xss=79, cmdi=78, pathtraver=22) and their safe cases. A file is vulnerable if any method is predicted vulnerable (any class, argmax). Semgrep alone = any finding on any method. Nothing was tuned here; no accuracy is reported.

## model

| cwe | files | vulnerable | TP | FP | FN | TN | precision | recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE-89 | 504 | 272 | 261 | 218 | 11 | 14 | 0.5449 | 0.9596 | 0.6951 | 0.9397 |
| CWE-79 | 455 | 246 | 146 | 127 | 100 | 82 | 0.5348 | 0.5935 | 0.5626 | 0.6077 |
| CWE-78 | 251 | 126 | 114 | 103 | 12 | 22 | 0.5253 | 0.9048 | 0.6647 | 0.824 |
| CWE-22 | 268 | 133 | 133 | 135 | 0 | 0 | 0.4963 | 1.0 | 0.6633 | 1.0 |
| overall | 1478 | 777 | 654 | 583 | 123 | 118 | 0.5287 | 0.8417 | 0.6495 | 0.8317 |

## semgrep_alone

| cwe | files | vulnerable | TP | FP | FN | TN | precision | recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CWE-89 | 504 | 272 | 272 | 225 | 0 | 7 | 0.5473 | 1.0 | 0.7074 | 0.9698 |
| CWE-79 | 455 | 246 | 229 | 165 | 17 | 44 | 0.5812 | 0.9309 | 0.7156 | 0.7895 |
| CWE-78 | 251 | 126 | 121 | 116 | 5 | 9 | 0.5105 | 0.9603 | 0.6667 | 0.928 |
| CWE-22 | 268 | 133 | 133 | 128 | 0 | 7 | 0.5096 | 1.0 | 0.6751 | 0.9481 |
| overall | 1478 | 777 | 755 | 634 | 22 | 67 | 0.5436 | 0.9717 | 0.6971 | 0.9044 |
