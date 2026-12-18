# Stage 1 — Semgrep alone (cleaned dataset, wider rules, 2026-12-12)

Data: `final_dataset_clean.jsonl` (unit-test code removed from both labels and all splits), project split.
Rules: `rules/seniordev_java_wide.yaml` (the team's custom rules, any parameter of any method is a source) + community rules.
"Flagged" = at least one finding mapped to our 4 CWEs. Older numbers: `team_rules/` (team rules as delivered), `seniordev-security-archive/old_results/stage1_before_cleaning/` (outside the project).

## 1. Dataset after cleaning
| split | methods | vulnerable | secure | SQLi | XSS | CmdInj | PathTrav |
|---|---:|---:|---:|---:|---:|---:|---:|
| train | 10,226 | 1,298 | 8,928 | 326 | 567 | 39 | 366 |
| val | 1,026 | 161 | 865 | 43 | 67 | 7 | 44 |
| test | 1,282 | 180 | 1,102 | 43 | 73 | 7 | 57 |
| **total** | **12,534** | **1,639** | **10,895** | **412** | **707** | **53** | **467** |

## 2. Coverage (whole dataset)
| group | methods | team rules | wider rules (used) |
|---|---:|---:|---:|
| vulnerable | 1,639 | 103 (6.3%) | **218 (13.3%)** |
| secure (all) | 10,895 | 149 (1.4%) | **441 (4.0%)** |
| - patched | 1,750 | 68 (3.9%) | **148 (8.5%)** |
| vulnerable SQLi | 412 | 62 (15.0%) | 94 (22.8%) |
| vulnerable XSS | 707 | 8 (1.1%) | 32 (4.5%) |
| vulnerable CmdInj | 53 | 1 (1.9%) | 3 (5.7%) |
| vulnerable PathTrav | 467 | 32 (6.9%) | 89 (19.1%) |

## 3. Why the wider rules (chosen on train + val, not on the test)
| rules | flagged | TP | FP | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| team rules | 231 | 94 | 137 | 0.407 | 0.064 | 0.111 |
| **any parameter (used)** | 590 | 197 | 393 | 0.334 | 0.135 | 0.192 |
| every sink call, no data flow | 830 | 259 | 571 | 0.312 | 0.178 | 0.226 |

The third one scores higher but only looks for a call the model already sees in the code; it follows no data.

## 4. Semgrep alone on the test split (1,282 methods, 180 vulnerable)
| | TP | FP | FN | precision | recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| team rules | 9 | 12 | 171 | 0.429 | 0.050 | 0.090 | 0.011 |
| **wider rules (used)** | 21 | 48 | 159 | 0.304 | 0.117 | **0.169** | 0.044 |
| flag every method | 180 | 1,102 | 0 | 0.140 | 1.000 | 0.246 | 1.000 |

By type (wider rules):
| type | TP | FP | FN | precision | recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| SQLi | 8 | 5 | 35 | 0.615 | 0.186 | 0.286 |
| XSS | 1 | 1 | 72 | 0.500 | 0.014 | 0.027 |
| CmdInj | 0 | 0 | 7 | 0.000 | 0.000 | 0.000 |
| PathTrav | 12 | 43 | 45 | 0.218 | 0.211 | 0.214 |

## 5. Pairs: vulnerable method vs its fixed version (696 pairs)
| flagged | team rules | wider rules |
|---|---:|---:|
| neither | 632 | 584 |
| both | 28 | 58 |
| only the vulnerable one | 33 | 48 |
| only the fixed one | 3 | 6 |

Not covered by either rule set: parameters of constructors, and values read from class fields.
